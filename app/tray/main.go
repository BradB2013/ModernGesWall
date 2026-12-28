//go:build windows

// gsw-tray: shows a notification when the driver blocks something and keeps a history.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"gsw/internal/win"
)

// must match shared/protocol.h
const (
	maxPath    = 260
	logEntries = 64
	cmdGetLog  = 3
)

type logEntry struct {
	Pid, Kind uint32
	Image     [64]uint16
	Path      [maxPath]uint16
}

type logReply struct {
	Total   uint32
	Entries [logEntries]logEntry
}

var (
	fltlib  = syscall.NewLazyDLL("fltlib.dll")
	connect = fltlib.NewProc("FilterConnectCommunicationPort")
	send    = fltlib.NewProc("FilterSendMessage")

	user32        = syscall.NewLazyDLL("user32.dll")
	shell32       = syscall.NewLazyDLL("shell32.dll")
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	notifyIcon    = shell32.NewProc("Shell_NotifyIconW")
	registerClass = user32.NewProc("RegisterClassExW")
	createWindow  = user32.NewProc("CreateWindowExW")
	defProc       = user32.NewProc("DefWindowProcW")
	getMessage    = user32.NewProc("GetMessageW")
	translate     = user32.NewProc("TranslateMessage")
	dispatch      = user32.NewProc("DispatchMessageW")
	setTimer      = user32.NewProc("SetTimer")
	loadIcon      = user32.NewProc("LoadIconW")
	createMenu    = user32.NewProc("CreatePopupMenu")
	appendMenu    = user32.NewProc("AppendMenuW")
	trackMenu     = user32.NewProc("TrackPopupMenu")
	destroyMenu   = user32.NewProc("DestroyMenu")
	cursorPos     = user32.NewProc("GetCursorPos")
	foreground    = user32.NewProc("SetForegroundWindow")
	postQuit      = user32.NewProc("PostQuitMessage")
	regMessage    = user32.NewProc("RegisterWindowMessageW")
	createMutex   = kernel32.NewProc("CreateMutexW")
)

type notifyData struct {
	Size             uint32
	Wnd              uintptr
	ID, Flags        uint32
	CallbackMessage  uint32
	Icon             uintptr
	Tip              [128]uint16
	State, StateMask uint32
	Info             [256]uint16
	Version          uint32
	InfoTitle        [64]uint16
	InfoFlags        uint32
	Guid             [16]byte
	BalloonIcon      uintptr
}

type wndClass struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSm                             uintptr
}

type point struct{ X, Y int32 }

type message struct {
	Wnd     uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

const (
	wmTimer, wmTray           = 0x113, 0x8001
	wmLButtonDblClk           = 0x203
	wmRButtonUp               = 0x205
	nimAdd, nimModify, nimDel = 0, 1, 2
	nifMessage, nifIcon       = 1, 2
	nifTip, nifInfo           = 4, 0x10

	menuHistory, menuRun, menuStart, menuStop, menuExit, menuList, menuBrowse, menuSettings, menuFiles, menuEdge = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
)

var (
	dir        string
	nid        notifyData
	lastTotal  uint32
	protected  bool
	taskbarMsg uintptr
)

func readLog() (*logReply, bool) {
	var port syscall.Handle
	hr, _, _ := connect.Call(uintptr(unsafe.Pointer(win.U(`\GswPort`))), 0, 0, 0, 0, uintptr(unsafe.Pointer(&port)))
	if int32(hr) < 0 {
		return nil, false
	}
	defer syscall.CloseHandle(port)
	cmd := uint32(cmdGetLog)
	reply := new(logReply)
	var got uint32
	hr, _, _ = send.Call(uintptr(port), uintptr(unsafe.Pointer(&cmd)), 4,
		uintptr(unsafe.Pointer(reply)), unsafe.Sizeof(*reply), uintptr(unsafe.Pointer(&got)))
	return reply, int32(hr) >= 0
}

func set(dst []uint16, s string) {
	u, _ := syscall.UTF16FromString(s)
	n := copy(dst[:len(dst)-1], u)
	dst[n] = 0
}

func update(op uintptr, title, text string) {
	nid.Flags = nifMessage | nifIcon | nifTip
	state := "GSW: driver not running"
	if protected {
		state = "GSW: driver running"
	}
	set(nid.Tip[:], state)
	if title != "" {
		nid.Flags |= nifInfo
		nid.InfoFlags = 2 // warning
		set(nid.InfoTitle[:], title)
		set(nid.Info[:], text)
	}
	notifyIcon.Call(op, uintptr(unsafe.Pointer(&nid)))
}

func describe(e *logEntry) string {
	a := toAlert(e)
	// %q keeps a hostile file name from forging extra history lines
	return fmt.Sprintf("%q (pid %d) %s %q %s", a.program, e.Pid, a.action, a.target, a.kind)
}

func poll() {
	restrictNew()
	r, ok := readLog()
	if ok != protected {
		protected = ok
		update(nimModify, "", "")
	}
	if !ok {
		lastTotal = 0
		return
	}
	if r.Total < lastTotal { // driver was reloaded
		lastTotal = 0
	}
	n := r.Total - lastTotal
	if n == 0 {
		return
	}
	lastTotal = r.Total
	missed := uint32(0)
	if n > logEntries {
		missed, n = n-logEntries, logEntries
	}
	f, err := os.OpenFile(filepath.Join(dir, "history.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	var alerts []alert
	for i := r.Total - n; i != r.Total; i++ {
		e := &r.Entries[i%logEntries]
		alerts = append(alerts, toAlert(e))
		if err == nil {
			fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05"), describe(e))
		}
	}
	if err == nil {
		if missed > 0 {
			fmt.Fprintf(f, "%d earlier events were not captured\r\n", missed)
		}
		f.Close()
	}
	showAlerts(alerts)
}

func start(path string, args ...string) {
	if err := exec.Command(path, args...).Start(); err != nil {
		win.Box(err.Error(), win.IconErr)
	}
}

func ctl(args ...string) bool {
	c := exec.Command(filepath.Join(dir, "gswctl.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			reason = err.Error()
		}
		if args[0] == "run" && len(args) > 1 {
			showFailure(filepath.Base(args[1]), reason)
		} else {
			win.Box(reason, win.IconErr)
		}
	}
	return err == nil
}

// showFailure reports a program that did not start, in the same popup as blocked actions.
func showFailure(program, reason string) {
	reason, _, _ = strings.Cut(reason, "\n")
	note(fmt.Sprintf("not started: %q: %s", program, clean(reason)))
	ownPopup := popup == 0 // started from Explorer: no tray windows in this process
	if ownPopup {
		createWindows()
	}
	showAlerts([]alert{{program: clean(program), action: "was not started", target: clean(strings.TrimSpace(reason))}})
	if !ownPopup {
		return
	}
	var m message
	for len(alerts) > 0 { // until the popup closes
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
			return
		}
		translate.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func fltmc(verb string) bool {
	c := exec.Command(win.System32("fltmc.exe"), verb, "gsw")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.CombinedOutput()
	if err != nil {
		win.Box(fmt.Sprintf("fltmc %s failed: %s", verb, out), win.IconErr)
	}
	return err == nil
}

func menu(wnd uintptr) {
	m, _, _ := createMenu.Call()
	add := func(id uintptr, text string) {
		appendMenu.Call(m, 0, id, uintptr(unsafe.Pointer(win.U(text))))
	}
	add(menuList, "Isolated programs")
	add(menuFiles, "Untrusted files...")
	add(menuSettings, "Settings...")
	add(menuHistory, "Open history")
	if protected {
		if edgePath() != "" {
			add(menuEdge, "Isolated Edge")
		}
		add(menuBrowse, "Run isolated...")
		add(menuRun, "Open isolated Command Prompt")
		add(menuStop, "Stop protection")
	} else {
		add(menuStart, "Start protection")
	}
	add(menuExit, "Exit tray (driver keeps running)")
	var p point
	cursorPos.Call(uintptr(unsafe.Pointer(&p)))
	foreground.Call(wnd)
	id, _, _ := trackMenu.Call(m, 0x100 /* return the id */, uintptr(p.X), uintptr(p.Y), 0, wnd, 0)
	destroyMenu.Call(m)
	switch id {
	case menuEdge:
		isolatedEdge()
	case menuBrowse:
		runIsolated()
	case menuSettings:
		showSettings()
	case menuFiles:
		showFiles()
	case menuList:
		showList()
	case menuHistory:
		path := filepath.Join(dir, "history.log")
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND, 0o644); err == nil {
			f.Close()
		}
		start(win.System32("notepad.exe"), path)
	case menuRun:
		ctl("run", win.System32("cmd.exe"))
	case menuStart:
		if fltmc("load") && !ctl("apply", filepath.Join(dir, "policy.txt")) {
			fltmc("unload")
		}
		poll()
	case menuStop:
		fltmc("unload")
		poll()
	case menuExit:
		notifyIcon.Call(nimDel, uintptr(unsafe.Pointer(&nid)))
		postQuit.Call(0)
	}
}

func wndProc(wnd, msg, wparam, lparam uintptr) uintptr {
	switch {
	case msg == wmTimer:
		poll()
		refreshList()
		return 0
	case msg == wmTray && (lparam == wmRButtonUp || lparam == wmLButtonDblClk):
		menu(wnd)
		return 0
	case msg == taskbarMsg: // Explorer restarted
		update(nimAdd, "", "")
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

func main() {
	runtime.LockOSThread()
	if !win.Elevate() {
		return
	}
	ole32.NewProc("OleInitialize").Call(0) // shortcuts and the folder picker
	exe, _ := os.Executable()
	dir = filepath.Dir(exe)
	// Explorer's right-click "Run isolated" starts us this way
	if len(os.Args) == 3 && os.Args[1] == "/run" {
		runTarget(os.Args[2])
		return
	}
	_, _, err := createMutex.Call(0, 0, uintptr(unsafe.Pointer(win.U(`Local\GswTray`))))
	if err == syscall.ERROR_ALREADY_EXISTS {
		return
	}
	class := wndClass{WndProc: syscall.NewCallback(wndProc), ClassName: win.U("GswTray")}
	class.Size = uint32(unsafe.Sizeof(class))
	registerClass.Call(uintptr(unsafe.Pointer(&class)))
	wnd, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(class.ClassName)), uintptr(unsafe.Pointer(win.U("GSW"))),
		0, 0, 0, 0, 0, 0, 0, 0, 0)
	taskbarMsg, _, _ = regMessage.Call(uintptr(unsafe.Pointer(win.U("TaskbarCreated"))))

	icon, _, _ := loadIcon.Call(0, 32518 /* IDI_SHIELD */)
	nid = notifyData{Wnd: wnd, ID: 1, CallbackMessage: wmTray, Icon: icon}
	nid.Size = uint32(unsafe.Sizeof(nid))
	openJob()
	createWindows()
	createMarker()
	_, protected = readLog()
	update(nimAdd, "", "")
	setTimer.Call(wnd, 1, 1000, 0)

	var m message
	for {
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		translate.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}
