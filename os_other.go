//go:build !windows

package main

import "os/exec"

func openWindow(url string)  { exec.Command("xdg-open", url).Start() }
func openFolder(path string) { exec.Command("xdg-open", path).Start() }
func pickFolder() string     { return "" }
