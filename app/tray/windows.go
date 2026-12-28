//go:build windows

// The notification popup and the "Isolated programs" window.
package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unsafe"

	"gsw/internal/win"
)

var (
	gdi32       = syscall.NewLazyDLL("gdi32.dll")
	solidBrush  = gdi32.NewProc("CreateSolidBrush")
	createFont  = gdi32.NewProc("CreateFontW")
	selectObj   = gdi32.NewProc("SelectObject")
	textColor   = gdi32.NewProc("SetTextColor")
	bkMode      = gdi32.NewProc("SetBkMode")
	textExtent  = gdi32.NewProc("GetTextExtentPoint32W")
	beginPaint  = user32.NewProc("BeginPaint")
	endPaint    = user32.NewProc("EndPaint")
	fillRect    = user32.NewProc("FillRect")
	drawText    = user32.NewProc("DrawTextW")
	showWindow  = user32.NewProc("ShowWindow")
	setPos      = user32.NewProc("SetWindowPos")
	invalidate  = user32.NewProc("InvalidateRect")
	sendMessage = user32.NewProc("SendMessageW")
	moveWindow  = user32.NewProc("MoveWindow")
	clientRect  = user32.NewProc("GetClientRect")
	killTimer   = user32.NewProc("KillTimer")
	sysParams   = user32.NewProc("SystemParametersInfoW")
	loadCursor  = user32.NewProc("LoadCursorW")

	queryImage = kernel32.NewProc("QueryFullProcessImageNameW")
	dosDevice  = kernel32.NewProc("QueryDosDeviceW")
)

type rect struct{ Left, Top, Right, Bottom int32 }

type paintStruct struct {
	DC                 uintptr
	Erase              int32
	Paint              rect
	Restore, IncUpdate int32
	Reserved           [32]byte
}

type alert struct{ program, action, target, kind string }

const (
	popupWidth, headerHeight, rowHeight = 430, 34, 44
	maxAlerts                           = 5
	popupMillis                         = 8000
)

var (
	popup, listWnd, listBox uintptr
	alerts                  []alert
	plainFont, boldFont     uintptr
	headerBrush, bodyBrush  uintptr
	listShown               string
	rowPids                 []uint32 // PID behind each list row, 0 for headings
	endButton, endAllButton uintptr
)

// clean drops control characters from names chosen by untrusted programs.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// friendly turns kernel names into C:\ and HKLM\ forms.
func friendly(path string) string {
	for _, p := range [][2]string{{`\REGISTRY\MACHINE`, "HKLM"}, {`\REGISTRY\USER`, "HKU"}} {
		if len(path) >= len(p[0]) && strings.EqualFold(path[:len(p[0])], p[0]) {
			return p[1] + path[len(p[0]):]
		}
	}
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		var buf [260]uint16
		r, _, _ := dosDevice.Call(uintptr(unsafe.Pointer(win.U(drive))), uintptr(unsafe.Pointer(&buf[0])), 260)
		if r == 0 {
			continue
		}
		dev := syscall.UTF16ToString(buf[:]) + `\`
		if len(path) >= len(dev) && strings.EqualFold(path[:len(dev)], dev) {
			return drive + `\` + path[len(dev):]
		}
	}
	return path
}

func toAlert(e *logEntry) alert {
	a := alert{program: clean(syscall.UTF16ToString(e.Image[:])), action: "BLOCKED access to"}
	if a.program == "" {
		a.program = fmt.Sprintf("Process %d", e.Pid)
	}
	a.target = clean(friendly(syscall.UTF16ToString(e.Path[:])))
	switch e.Kind {
	case 1:
		a.kind = "(File)"
	case 2:
		a.kind = "(Registry)"
	case 3:
		a.action, a.target, a.kind = "BLOCKED connection", "Network access", "(Network)"
	default:
		a.kind = "(Process)"
	}
	return a
}

func showAlerts(fresh []alert) {
	alerts = append(alerts, fresh...)
	if len(alerts) > maxAlerts {
		alerts = alerts[len(alerts)-maxAlerts:]
	}
	var work rect
	sysParams.Call(0x30 /* work area */, 0, uintptr(unsafe.Pointer(&work)), 0)
	h := int32(headerHeight + rowHeight*len(alerts) + 6)
	x, y := work.Right-popupWidth-8, work.Bottom-h-8
	// topmost, shown without taking focus
	setPos.Call(popup, ^uintptr(0), uintptr(x), uintptr(y), popupWidth, uintptr(h), 0x10|0x40)
	invalidate.Call(popup, 0, 1)
	setTimer.Call(popup, 2, popupMillis, 0)
}

func hidePopup() {
	killTimer.Call(popup, 2)
	showWindow.Call(popup, 0)
	alerts = nil
}

func draw(dc, font uintptr, s string, r rect, flags uintptr) {
	selectObj.Call(dc, font)
	u, _ := syscall.UTF16FromString(s)
	// single line, vertically centred, '&' shown literally
	drawText.Call(dc, uintptr(unsafe.Pointer(&u[0])), ^uintptr(0), uintptr(unsafe.Pointer(&r)), flags|0x20|0x4|0x800)
}

func width(dc, font uintptr, s string) int32 {
	selectObj.Call(dc, font)
	u, _ := syscall.UTF16FromString(s)
	var size point
	textExtent.Call(dc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&size)))
	return size.X
}

func paint(wnd uintptr) {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	var all rect
	clientRect.Call(wnd, uintptr(unsafe.Pointer(&all)))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&all)), bodyBrush)
	head := rect{0, 0, all.Right, headerHeight}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&head)), headerBrush)
	bkMode.Call(dc, 1 /* transparent */)
	textColor.Call(dc, 0x8B3A1F) // blue, as 0xBBGGRR
	draw(dc, boldFont, "GSW Policy Notifications", rect{12, 0, all.Right - 36, headerHeight}, 0)
	textColor.Call(dc, 0x1F1FC0) // red
	draw(dc, boldFont, "\u2715", rect{all.Right - 32, 0, all.Right - 10, headerHeight}, 0x1)
	textColor.Call(dc, 0x101010)
	y := int32(headerHeight + 3)
	for _, a := range alerts {
		nameWidth := width(dc, boldFont, a.program)
		if nameWidth > all.Right/2 {
			nameWidth = all.Right / 2
		}
		draw(dc, boldFont, a.program, rect{10, y, 10 + nameWidth, y + 21}, 0x8000 /* end ellipsis */)
		draw(dc, plainFont, " "+a.action, rect{10 + nameWidth, y, all.Right - 8, y + 21}, 0)
		draw(dc, plainFont, a.target+" "+a.kind, rect{10, y + 21, all.Right - 8, y + 42}, 0x4000 /* path ellipsis */)
		y += rowHeight
	}
}

func popupProc(wnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case 0x000F: // paint
		paint(wnd)
		return 0
	case wmTimer:
		hidePopup()
		return 0
	case 0x0021: // mouse activate: never take focus
		return 3
	case 0x0202: // left click: the X closes, anywhere else opens the history
		x, y := int32(int16(lparam)), int32(int16(lparam>>16))
		if !(y < headerHeight && x > popupWidth-40) {
			start(win.System32("notepad.exe"), filepath.Join(dir, "history.log"))
		}
		hidePopup()
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

func imagePath(pid uint32) string {
	h, err := syscall.OpenProcess(0x1000 /* query limited */, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	var buf [1024]uint16
	n := uint32(len(buf))
	if r, _, _ := queryImage.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func addRow(s string) {
	sendMessage.Call(listBox, 0x180, 0, uintptr(unsafe.Pointer(win.U(s))))
}

func refreshList() {
	if listShown == "" {
		return // window closed
	}
	var rows []string
	pids := map[string]uint32{}
	for _, pid := range isolatedPids() {
		path := imagePath(pid)
		if path == "" {
			continue // already gone
		}
		row := fmt.Sprintf("%s\t%d\t%s", clean(filepath.Base(path)), pid, clean(path))
		rows = append(rows, row)
		pids[row] = pid
	}
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i]) < strings.ToLower(rows[j]) })
	now := "shown\n" + strings.Join(rows, "\n")
	if !protected {
		now = "off"
	}
	if now == listShown {
		return // avoid flicker and keep the scroll position
	}
	listShown = now
	// remember selection and scroll position across the rebuild
	var selected uint32
	if i, _, _ := sendMessage.Call(listBox, 0x188, 0, 0); int(i) >= 0 && int(i) < len(rowPids) {
		selected = rowPids[i]
	}
	top, _, _ := sendMessage.Call(listBox, 0x18E, 0, 0)
	rowPids = nil
	sendMessage.Call(listBox, 0x184, 0, 0)
	switch {
	case !protected:
		addRow("The driver is not running.")
	case len(rows) == 0:
		addRow("No programs are running isolated.")
	default:
		addRow("Program\tPID\tLocation")
		rowPids = append(rowPids, 0)
		for _, r := range rows {
			addRow(r)
			rowPids = append(rowPids, pids[r])
			if pids[r] == selected {
				sendMessage.Call(listBox, 0x186 /* select */, uintptr(len(rowPids)-1), 0)
			}
		}
		sendMessage.Call(listBox, 0x197 /* scroll */, top, 0)
	}
}

func showList() {
	listShown = "new"
	refreshList()
	showWindow.Call(listWnd, 9 /* restore */)
	foreground.Call(listWnd)
}

func listProc(wnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case 0x0005: // size
		w, h := lparam&0xffff, lparam>>16&0xffff
		if h < 44 {
			return 0
		}
		moveWindow.Call(listBox, 0, 0, w, h-44, 1)
		moveWindow.Call(endButton, 8, h-36, 120, 28, 1)
		moveWindow.Call(endAllButton, 136, h-36, 140, 28, 1)
		return 0
	case 0x0111: // button click
		switch wparam & 0xffff {
		case 1:
			endSelected()
		case 2:
			endAll()
		}
		return 0
	case 0x0010: // close: just hide
		listShown = ""
		showWindow.Call(wnd, 0)
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

func newClass(name string, proc uintptr, brush uintptr) {
	cursor, _, _ := loadCursor.Call(0, 32512 /* arrow */)
	c := wndClass{WndProc: proc, ClassName: win.U(name), Cursor: cursor, Background: brush}
	c.Size = uint32(unsafe.Sizeof(c))
	registerClass.Call(uintptr(unsafe.Pointer(&c)))
}

func font(weight uintptr) uintptr {
	f, _, _ := createFont.Call(^uintptr(16), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(win.U("Segoe UI"))))
	return f
}

func createWindows() {
	plainFont, boldFont = font(400), font(700)
	headerBrush, _, _ = solidBrush.Call(0x66D9FF) // gold
	bodyBrush, _, _ = solidBrush.Call(0xCCFFFF)   // pale yellow

	newClass("GswPopup", syscall.NewCallback(popupProc), 0)
	// topmost, no taskbar button, no activation; borderless popup with a thin frame
	popup, _, _ = createWindow.Call(0x8|0x80|0x08000000, uintptr(unsafe.Pointer(win.U("GswPopup"))), 0,
		0x80000000|0x00800000, 0, 0, popupWidth, 100, 0, 0, 0, 0)

	newClass("GswList", syscall.NewCallback(listProc), 6)
	listWnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswList"))),
		uintptr(unsafe.Pointer(win.U("GSW - Isolated programs"))),
		0x00CF0000 /* overlapped window */, 200, 200, 760, 360, 0, 0, 0, 0)
	listBox, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("LISTBOX"))), 0,
		0x40000000|0x10000000|0x00200000|0x00100000|0x100|0x80,
		0, 0, 744, 320, listWnd, 0, 0, 0)
	sendMessage.Call(listBox, 0x30 /* set font */, plainFont, 1)
	tabs := [2]int32{110, 150}
	sendMessage.Call(listBox, 0x192, 2, uintptr(unsafe.Pointer(&tabs[0])))
	sendMessage.Call(listBox, 0x194 /* horizontal extent */, 1400, 0)
	button := func(text string, id uintptr) uintptr {
		b, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(win.U("BUTTON"))), uintptr(unsafe.Pointer(win.U(text))),
			0x40000000|0x10000000, 0, 0, 120, 28, listWnd, id, 0, 0)
		sendMessage.Call(b, 0x30, plainFont, 1)
		return b
	}
	endButton, endAllButton = button("End task", 1), button("End all isolated", 2)
	// lay out now that the buttons exist
	var r rect
	clientRect.Call(listWnd, uintptr(unsafe.Pointer(&r)))
	listProc(listWnd, 0x0005, 0, uintptr(r.Right)|uintptr(r.Bottom)<<16)
}
