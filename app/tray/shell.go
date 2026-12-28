//go:build windows

// Shortcut resolving for "Run isolated", and the red frame around isolated windows.
package main

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"gsw/internal/win"
)

var (
	ole32          = syscall.NewLazyDLL("ole32.dll")
	createInstance = ole32.NewProc("CoCreateInstance")
)

type guid struct {
	a    uint32
	b, c uint16
	d    [8]byte
}

var com = [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}

// method calls entry n of a COM object's vtable.
func method(obj uintptr, n int, args ...uintptr) int32 {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	fn := *(*uintptr)(unsafe.Pointer(vtbl + uintptr(n)*unsafe.Sizeof(vtbl)))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{obj}, args...)...)
	return int32(r)
}

func shortcutTarget(path string) string {
	clsid := guid{0x00021401, 0, 0, com}      // ShellLink
	iidLink := guid{0x000214F9, 0, 0, com}    // IShellLinkW
	iidPersist := guid{0x0000010B, 0, 0, com} // IPersistFile
	var link, persist uintptr
	r, _, _ := createInstance.Call(uintptr(unsafe.Pointer(&clsid)), 0, 1,
		uintptr(unsafe.Pointer(&iidLink)), uintptr(unsafe.Pointer(&link)))
	if int32(r) < 0 {
		return ""
	}
	defer method(link, 2) // Release
	if method(link, 0, uintptr(unsafe.Pointer(&iidPersist)), uintptr(unsafe.Pointer(&persist))) < 0 {
		return ""
	}
	defer method(persist, 2)
	if method(persist, 5 /* Load */, uintptr(unsafe.Pointer(win.U(path))), 0) < 0 {
		return ""
	}
	var buf [1024]uint16
	method(link, 3 /* GetPath */, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	return syscall.UTF16ToString(buf[:])
}

func runTarget(path string) {
	if strings.EqualFold(filepath.Ext(path), ".lnk") {
		path = shortcutTarget(path)
	}
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		win.Box("Only programs, or shortcuts to programs, can be run isolated.", win.IconInf)
		return
	}
	ctl("run", path)
}

var (
	foregroundWnd = user32.NewProc("GetForegroundWindow")
	windowPid     = user32.NewProc("GetWindowThreadProcessId")
	windowRect    = user32.NewProc("GetWindowRect")
	isIconic      = user32.NewProc("IsIconic")
	dpiContext    = user32.NewProc("SetThreadDpiAwarenessContext")
	dwmAttribute  = syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmGetWindowAttribute")

	marker     [4]uintptr
	markerRect rect
)

// physical switches this thread to real pixels and returns the previous setting.
func physical() uintptr {
	if dpiContext.Find() != nil {
		return 0
	}
	old, _, _ := dpiContext.Call(^uintptr(3)) // per monitor aware v2
	return old
}

func restoreDpi(old uintptr) {
	if old != 0 {
		dpiContext.Call(old)
	}
}

func markerProc(wnd, msg, wparam, lparam uintptr) uintptr {
	if wnd == marker[0] && msg == wmTimer {
		moveMarker()
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

func createMarker() {
	defer restoreDpi(physical())
	red, _, _ := solidBrush.Call(0x2020E0)
	newClass("GswMarker", syscall.NewCallback(markerProc), red)
	for i := range marker {
		// topmost, no taskbar button, never activated, clicks pass through
		marker[i], _, _ = createWindow.Call(0x8|0x80|0x08000000|0x80000|0x20,
			uintptr(unsafe.Pointer(win.U("GswMarker"))), 0, 0x80000000, 0, 0, 0, 0, 0, 0, 0, 0)
		user32.NewProc("SetLayeredWindowAttributes").Call(marker[i], 0, 255, 2)
	}
	setTimer.Call(marker[0], 3, 200, 0)
}

func moveMarker() {
	defer restoreDpi(physical())
	var r rect
	var pid uint32
	wnd, _, _ := foregroundWnd.Call()
	if wnd != 0 {
		windowPid.Call(wnd, uintptr(unsafe.Pointer(&pid)))
	}
	iconic, _, _ := isIconic.Call(wnd)
	// handled holds the isolated PIDs from the last poll
	if wnd != 0 && iconic == 0 && handled[pid] {
		// the visible frame, without the invisible resize border
		if hr, _, _ := dwmAttribute.Call(wnd, 9, uintptr(unsafe.Pointer(&r)), unsafe.Sizeof(r)); hr != 0 {
			windowRect.Call(wnd, uintptr(unsafe.Pointer(&r)))
		}
	}
	if r == markerRect {
		return
	}
	markerRect = r
	const t = 4
	w, h := r.Right-r.Left, r.Bottom-r.Top
	sides := [4][4]int32{{r.Left, r.Top, w, t}, {r.Left, r.Bottom - t, w, t},
		{r.Left, r.Top, t, h}, {r.Right - t, r.Top, t, h}}
	for i, s := range sides {
		if w <= 0 || h <= 0 {
			showWindow.Call(marker[i], 0)
			continue
		}
		setPos.Call(marker[i], ^uintptr(0), uintptr(s[0]), uintptr(s[1]), uintptr(s[2]), uintptr(s[3]), 0x10|0x40)
	}
}
