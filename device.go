package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// userError is a problem the person can fix; Code picks the help text in the UI.
type userError struct{ Code, Msg string }

func (e *userError) Error() string { return e.Msg }

const (
	ioTimeout  = 30 * time.Second
	maxMessage = 64 << 20
)

// idleConn fails an operation if the device goes quiet (for example, unplugged).
type idleConn struct{ net.Conn }

func (c idleConn) Read(p []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(ioTimeout))
	return c.Conn.Read(p)
}
func (c idleConn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	return c.Conn.Write(p)
}

// ---- Apple's USB service (installed with iTunes / Apple Devices) ----

func muxDial() (net.Conn, error) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:27015", 3*time.Second)
	if err != nil {
		return nil, &userError{"no-itunes", "iTunes isn't running, so the PC can't talk to the iPod yet."}
	}
	return idleConn{c}, nil
}

func muxCall(c net.Conn, req dict) (dict, error) {
	req["ProgName"] = "iPodTransfer"
	req["ClientVersionString"] = "iPodTransfer 1.0"
	req["kLibUSBMuxVersion"] = 3
	body := plistEncode(req)
	h := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(h[0:], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(h[4:], 1)
	binary.LittleEndian.PutUint32(h[8:], 8)
	binary.LittleEndian.PutUint32(h[12:], 1)
	if _, err := c.Write(append(h, body...)); err != nil {
		return nil, err
	}
	h = h[:16]
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(h)
	if n < 16 || n > maxMessage {
		return nil, errors.New("unexpected reply from Apple's USB service")
	}
	body = make([]byte, n-16)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return plistDict(body)
}

type muxDevice struct {
	ID   int64
	UDID string
}

func muxFindDevice() (*muxDevice, error) {
	c, err := muxDial()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	r, err := muxCall(c, dict{"MessageType": "ListDevices"})
	if err != nil {
		return nil, err
	}
	list, _ := r["DeviceList"].([]any)
	for _, e := range list {
		d, _ := e.(dict)
		p, _ := d["Properties"].(dict)
		if t, _ := p["ConnectionType"].(string); t != "" && t != "USB" {
			continue
		}
		id, _ := d["DeviceID"].(int64)
		udid, _ := p["SerialNumber"].(string)
		return &muxDevice{id, udid}, nil
	}
	return nil, &userError{"no-device", "No iPod found. Plug it in with a USB cable and unlock it."}
}

func (d *muxDevice) connect(port int) (net.Conn, error) {
	c, err := muxDial()
	if err != nil {
		return nil, err
	}
	r, err := muxCall(c, dict{"MessageType": "Connect", "DeviceID": d.ID,
		"PortNumber": (port&0xff)<<8 | port>>8})
	if err == nil {
		if n, _ := r["Number"].(int64); n != 0 {
			err = &userError{"no-device", "The iPod was found but isn't answering. Unplug it, plug it back in and unlock it."}
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (d *muxDevice) pairRecord() (dict, error) {
	if c, err := muxDial(); err == nil {
		defer c.Close()
		if r, err := muxCall(c, dict{"MessageType": "ReadPairRecord", "PairRecordID": d.UDID}); err == nil {
			if b, ok := r["PairRecordData"].([]byte); ok {
				return plistDict(b)
			}
		}
	}
	if runtime.GOOS == "windows" && !strings.ContainsAny(d.UDID, `/\.`) {
		p := filepath.Join(os.Getenv("ProgramData"), "Apple", "Lockdown", d.UDID+".plist")
		if b, err := os.ReadFile(p); err == nil {
			return plistDict(b)
		}
	}
	return nil, errTrust
}

var errTrust = &userError{"trust", "The iPod hasn't trusted this PC yet."}
var errLocked = &userError{"locked", "The iPod is locked."}

// ---- lockdown: the iPod's front door ----

type lockdown struct {
	c    net.Conn
	pair dict
}

func (l *lockdown) call(req dict) (dict, error) {
	req["Label"] = "iPodTransfer"
	b := plistEncode(req)
	h := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	if _, err := l.c.Write(append(h, b...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(l.c, h); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h)
	if n > maxMessage {
		return nil, errors.New("unexpected reply from the iPod")
	}
	b = make([]byte, n)
	if _, err := io.ReadFull(l.c, b); err != nil {
		return nil, err
	}
	r, err := plistDict(b)
	if err != nil {
		return nil, err
	}
	if e, _ := r["Error"].(string); e != "" {
		switch e {
		case "PasswordProtected":
			return nil, errLocked
		case "InvalidHostID", "PairingDialogResponsePending", "UserDeniedPairing", "InvalidPairRecord", "SessionInactive":
			return nil, errTrust
		}
		return nil, fmt.Errorf("the iPod answered with %q", e)
	}
	return r, nil
}

func startModern(c net.Conn, pair dict) (net.Conn, error) {
	crt, _ := pair["HostCertificate"].([]byte)
	key, _ := pair["HostPrivateKey"].([]byte)
	kp, err := tls.X509KeyPair(bytes.TrimRight(crt, "\x00"), bytes.TrimRight(key, "\x00"))
	if err != nil {
		return nil, errTrust
	}
	// iPods use self-signed certificates and, on older iOS, TLS 1.0-era ciphers.
	t := tls.Client(c, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &kp, nil },
	})
	if err := t.Handshake(); err != nil {
		return nil, err
	}
	return t, nil
}

type deviceInfo struct {
	Name, Model, OS, UDID string
}

// trace keeps a short technical log of the last connection, shown when it fails.
// It never holds keys, passwords or song names.
var trace struct {
	sync.Mutex
	lines []string
}

func note(f string, a ...any) {
	trace.Lock()
	trace.lines = append(trace.lines, fmt.Sprintf(f, a...))
	trace.Unlock()
}

type security struct {
	name  string
	start func(net.Conn, dict) (net.Conn, error)
}

var (
	secModern = security{"TLS 1.2", startModern}
	secTLS10  = security{"TLS 1.0", func(c net.Conn, p dict) (net.Conn, error) { return startLegacy(c, p, verTLS10) }}
	secSSL3   = security{"SSL 3.0", func(c net.Conn, p dict) (net.Conn, error) { return startLegacy(c, p, verSSL3) }}
)

// session opens lockdown and secures it one particular way.
func (d *muxDevice) session(pair dict, sec security) (*lockdown, net.Conn, error) {
	raw, err := d.connect(62078)
	if err != nil {
		return nil, nil, err
	}
	l := &lockdown{c: raw, pair: pair}
	s, err := l.call(dict{"Request": "StartSession", "HostID": pair["HostID"], "SystemBUID": pair["SystemBUID"]})
	if err != nil {
		raw.Close()
		note("StartSession: %v", err)
		return nil, nil, err
	}
	if on, _ := s["EnableSessionSSL"].(bool); on {
		if l.c, err = sec.start(raw, pair); err != nil {
			raw.Close()
			note("%s: %v", sec.name, err)
			return nil, nil, &secureError{err}
		}
		note("%s: connected", sec.name)
	} else {
		note("no encryption requested")
	}
	return l, raw, nil
}

type secureError struct{ error }

// openDevice connects and returns a read-only file session.
func openDevice() (*afc, *deviceInfo, error) {
	trace.Lock()
	trace.lines = []string{"iPod Transfer 1.1"}
	trace.Unlock()
	d, err := muxFindDevice()
	if err != nil {
		return nil, nil, err
	}
	pair, err := d.pairRecord()
	if err != nil {
		return nil, nil, err
	}
	info := &deviceInfo{UDID: d.UDID}
	get := func(l *lockdown, k string, p *string) {
		if r, err := l.call(dict{"Request": "GetValue", "Key": k}); err == nil {
			if v, _ := r["Value"].(string); v != "" {
				*p = v
			}
		} else {
			note("GetValue %s: %v", k, err)
		}
	}
	// The iOS version is readable before securing the link and decides how to do so.
	if c, err := d.connect(62078); err == nil {
		l := &lockdown{c: c}
		get(l, "ProductVersion", &info.OS)
		get(l, "ProductType", &info.Model)
		c.Close()
	}
	note("device %s, iOS %s", info.Model, info.OS)
	order := []security{secModern, secTLS10, secSSL3}
	major, _ := strconv.Atoi(strings.SplitN(info.OS, ".", 2)[0])
	if major > 0 && major < 10 {
		order = []security{secTLS10, secSSL3, secModern}
	}
	var l *lockdown
	var raw net.Conn
	var sec security
	for _, sec = range order {
		if l, raw, err = d.session(pair, sec); err == nil {
			break
		}
		var se *secureError
		if !errors.As(err, &se) {
			return nil, nil, err
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("the iPod refused a secure connection (%w)", err)
	}
	defer raw.Close()
	get(l, "DeviceName", &info.Name)
	r, err := l.call(dict{"Request": "StartService", "Service": "com.apple.afc"})
	if err != nil {
		note("StartService: %v", err)
		return nil, nil, err
	}
	port, _ := r["Port"].(int64)
	sc, err := d.connect(int(port))
	if err != nil {
		note("file service: %v", err)
		return nil, nil, err
	}
	fc := sc
	if on, _ := r["EnableServiceSSL"].(bool); on {
		if fc, err = sec.start(sc, pair); err != nil {
			sc.Close()
			note("file service %s: %v", sec.name, err)
			return nil, nil, err
		}
	}
	note("file service open")
	return &afc{c: fc, raw: sc}, info, nil
}

// ---- AFC: Apple's file protocol. Only reading operations exist here. ----

type afc struct {
	c, raw net.Conn
	seq    uint64
}

type afcStatus uint64

func (s afcStatus) Error() string {
	switch s {
	case 8:
		return "file not found on the iPod"
	case 10:
		return "the iPod refused access to this file"
	}
	return fmt.Sprintf("iPod file error %d", uint64(s))
}

const (
	opStatus, opData, opReadDir, opFileInfo       = 1, 2, 3, 10
	opOpen, opOpenResult, opRead, opSeek, opClose = 13, 14, 15, 17, 20
)

func (a *afc) Close() { a.raw.Close() }

func (a *afc) call(op uint64, args []byte) (uint64, []byte, error) {
	a.seq++
	b := make([]byte, 40, 40+len(args))
	copy(b, "CFA6LPAA")
	n := uint64(40 + len(args))
	binary.LittleEndian.PutUint64(b[8:], n)
	binary.LittleEndian.PutUint64(b[16:], n)
	binary.LittleEndian.PutUint64(b[24:], a.seq)
	binary.LittleEndian.PutUint64(b[32:], op)
	if _, err := a.c.Write(append(b, args...)); err != nil {
		return 0, nil, err
	}
	h := make([]byte, 40)
	if _, err := io.ReadFull(a.c, h); err != nil {
		return 0, nil, fmt.Errorf("the connection to the iPod was lost (%v)", err)
	}
	n = binary.LittleEndian.Uint64(h[8:])
	if string(h[:8]) != "CFA6LPAA" || n < 40 || n > maxMessage {
		return 0, nil, errors.New("unexpected reply from the iPod")
	}
	body := make([]byte, n-40)
	if _, err := io.ReadFull(a.c, body); err != nil {
		return 0, nil, err
	}
	rop := binary.LittleEndian.Uint64(h[32:])
	if rop == opStatus && len(body) >= 8 {
		if s := binary.LittleEndian.Uint64(body); s != 0 {
			return rop, nil, afcStatus(s)
		}
	}
	return rop, body, nil
}

func absPath(p string) string { return "/" + strings.TrimPrefix(p, "/") }

func (a *afc) strings(op uint64, path string) ([]string, error) {
	_, b, err := a.call(op, append([]byte(absPath(path)), 0))
	if err != nil {
		return nil, err
	}
	s := strings.TrimSuffix(string(b), "\x00")
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\x00"), nil
}

func (a *afc) ReadDir(path string) ([]string, error) { return a.strings(opReadDir, path) }

func (a *afc) Size(path string) (int64, error) {
	kv, err := a.strings(opFileInfo, path)
	if err != nil {
		return 0, err
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] == "st_size" {
			var n int64
			_, err := fmt.Sscan(kv[i+1], &n)
			return n, err
		}
	}
	return 0, errors.New("the iPod didn't report a file size")
}

type afcFile struct {
	a   *afc
	h   uint64
	pos int64
}

func (a *afc) Open(path string) (*afcFile, error) {
	args := binary.LittleEndian.AppendUint64(nil, 1) // 1 = read only
	op, b, err := a.call(opOpen, append(append(args, absPath(path)...), 0))
	if err != nil {
		return nil, err
	}
	if op != opOpenResult || len(b) < 8 {
		return nil, errors.New("the iPod couldn't open the file")
	}
	return &afcFile{a: a, h: binary.LittleEndian.Uint64(b)}, nil
}

func (f *afcFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 512<<10 {
		p = p[:512<<10]
	}
	args := binary.LittleEndian.AppendUint64(nil, f.h)
	args = binary.LittleEndian.AppendUint64(args, uint64(len(p)))
	op, b, err := f.a.call(opRead, args)
	if err != nil {
		return 0, err
	}
	if op != opData || len(b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b)
	f.pos += int64(n)
	return n, nil
}

func (f *afcFile) ReadAt(p []byte, off int64) (int, error) {
	if off != f.pos {
		args := binary.LittleEndian.AppendUint64(nil, f.h)
		args = binary.LittleEndian.AppendUint64(args, 0)
		args = binary.LittleEndian.AppendUint64(args, uint64(off))
		if _, _, err := f.a.call(opSeek, args); err != nil {
			return 0, err
		}
		f.pos = off
	}
	return io.ReadFull(f, p)
}

func (f *afcFile) Close() { f.a.call(opClose, binary.LittleEndian.AppendUint64(nil, f.h)) }

func (a *afc) ReadFile(path string) ([]byte, error) {
	f, err := a.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<30))
}
