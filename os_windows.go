package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	shell32 = syscall.NewLazyDLL("shell32.dll")
	ole32   = syscall.NewLazyDLL("ole32.dll")
	user32  = syscall.NewLazyDLL("user32.dll")
)

// openWindow shows the app in its own Edge window, or the default browser.
func openWindow(url string) {
	for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
		exe := filepath.Join(os.Getenv(v), "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(exe); err == nil && exec.Command(exe, "--app="+url, "--window-size=1060,760").Start() == nil {
			return
		}
	}
	shellOpen(url)
}

func openFolder(path string) { shellOpen(path) }

func shellOpen(target string) {
	verb, _ := syscall.UTF16PtrFromString("open")
	t, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return
	}
	shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(t)), 0, 0, 1)
}

type browseInfo struct {
	owner, root uintptr
	display     *uint16
	title       *uint16
	flags       uint32
	fn, param   uintptr
	image       int32
}

// pickFolder shows the standard Windows "choose a folder" dialog.
func pickFolder() string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ole32.NewProc("OleInitialize").Call(0)
	defer ole32.NewProc("OleUninitialize").Call()
	title, _ := syscall.UTF16PtrFromString("Choose where to save your music")
	name := make([]uint16, 260)
	owner, _, _ := user32.NewProc("GetForegroundWindow").Call()
	bi := browseInfo{owner: owner, display: &name[0], title: title, flags: 0x1 | 0x40} // real folders, new-style dialog
	id, _, _ := shell32.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&bi)))
	if id == 0 {
		return ""
	}
	defer ole32.NewProc("CoTaskMemFree").Call(id)
	path := make([]uint16, 32768)
	ok, _, _ := shell32.NewProc("SHGetPathFromIDListEx").Call(id, uintptr(unsafe.Pointer(&path[0])), uintptr(len(path)), 0)
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(path)
}
