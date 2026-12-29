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

type alert struct {
	program, action, target, kind string
	allowed                       bool // let through, not blocked
	redirected                    bool // changed in a private copy, not blocked
	network                       bool // a refused connection
}

const (
	popupWidth, headerHeight, rowHeight = 430, 34, 44
	maxAlerts                           = 5
	popupMillis                         = 8000
)

var (
	popup, allowedPopup      uintptr
	redirectPopup            uintptr
	redirectAlerts           []alert
	redirectHead, redirectBg uintptr
	networkPopup             uintptr
	networkAlerts            []alert
	networkHead, networkBody uintptr
	blockedHead, blockedBody uintptr
	listBox                  uintptr
	running                  *dialog
	alerts, allowedAlerts    []alert
	allowedHead, allowedBody uintptr
	plainFont, boldFont      uintptr
	headerBrush, bodyBrush   uintptr
	listShown                string
	rowPids                  []uint32 // PID behind each list row, 0 for headings
	endButton, endAllButton  uintptr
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
		a.action, a.network, a.kind = "BLOCKED connection", true, "(Network)"
		if a.target == "" {
			a.target = "Network access"
		}
	case 11:
		a.action, a.kind = "was stopped from loading", "(Untrusted library)"
	case 10:
		a.action, a.kind = "is now isolated, after opening", "(Untrusted file)"
	case 8, 9:
		a.action, a.redirected, a.kind = "change redirected", true, "(File)"
		if e.Kind == 9 {
			a.kind = "(Registry)"
		}
	case 5, 6, 7:
		a.action, a.allowed = "was allowed", true
		a.kind = map[uint32]string{5: "(Signed by Microsoft)", 6: "(Trusted publisher)", 7: "(Trusted by your rules)"}[e.Kind]
	default:
		a.kind = "(Process)"
		if e.Image[0] == 0 { // stopped before it started
			a.program = a.target[strings.LastIndex(a.target, `\`)+1:]
		}
	}
	return a
}

// Four popups share the corner: from the bottom, blocked actions, redirected changes,
// blocked connections and what was allowed.
func showAlerts(fresh []alert) {
	var blocked, redirected, network, allowed []alert
	for _, a := range fresh {
		switch {
		case a.allowed:
			allowed = append(allowed, a)
		case a.network:
			network = append(network, a)
		case a.redirected:
			redirected = append(redirected, a)
		default:
			blocked = append(blocked, a)
		}
	}
	latest := func(list []alert) []alert {
		if len(list) > maxAlerts {
			return list[len(list)-maxAlerts:]
		}
		return list
	}
	alerts = latest(append(alerts, blocked...))
	redirectAlerts = latest(append(redirectAlerts, redirected...))
	allowedAlerts = latest(append(allowedAlerts, allowed...))
	networkAlerts = latest(append(networkAlerts, network...))
	restack()
	for _, p := range []struct {
		wnd  uintptr
		list []alert
	}{{popup, blocked}, {redirectPopup, redirected}, {networkPopup, network}, {allowedPopup, allowed}} {
		if len(p.list) > 0 {
			invalidate.Call(p.wnd, 0, 1)
			setTimer.Call(p.wnd, 2, popupMillis, 0)
		}
	}
}

// restack places the popups that have something to show, from the bottom up.
func restack() {
	var work rect
	sysParams.Call(0x30 /* work area */, 0, uintptr(unsafe.Pointer(&work)), 0)
	bottom := work.Bottom - 8
	for _, p := range []struct {
		wnd  uintptr
		rows int
	}{{popup, len(alerts)}, {redirectPopup, len(redirectAlerts)}, {networkPopup, len(networkAlerts)}, {allowedPopup, len(allowedAlerts)}} {
		if p.rows == 0 {
			continue
		}
		h := int32(headerHeight + rowHeight*p.rows + 6)
		// topmost, shown without taking focus
		setPos.Call(p.wnd, ^uintptr(0), uintptr(work.Right-popupWidth-8), uintptr(bottom-h), popupWidth,
			uintptr(h), 0x10|0x40)
		bottom -= h + 8
	}
}

func hidePopup(wnd uintptr) {
	killTimer.Call(wnd, 2)
	showWindow.Call(wnd, 0)
	switch wnd {
	case allowedPopup:
		allowedAlerts = nil
	case redirectPopup:
		redirectAlerts = nil
	case networkPopup:
		networkAlerts = nil
	default:
		alerts = nil
	}
	restack()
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
	list, body, header, title := alerts, blockedBody, blockedHead, "GSW Policy Notifications"
	ink := uintptr(0x14147A) // dark red, as 0xBBGGRR
	switch wnd {
	case allowedPopup:
		list, body, header, title = allowedAlerts, allowedBody, allowedHead, "The following was allowed"
		ink = 0x1E4A14 // dark green
	case redirectPopup:
		list, body, header, title = redirectAlerts, redirectBg, redirectHead, "Redirected to private copies"
		ink = 0x8B3A1F // blue
	case networkPopup:
		list, body, header, title = networkAlerts, networkBody, networkHead, "Network activity blocked"
		ink = 0x3D2F25 // slate
	}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&all)), body)
	head := rect{0, 0, all.Right, headerHeight}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&head)), header)
	bkMode.Call(dc, 1 /* transparent */)
	textColor.Call(dc, ink)
	drawLogo(dc, 10, 8, 18)
	draw(dc, boldFont, title, rect{34, 0, all.Right - 36, headerHeight}, 0)
	textColor.Call(dc, 0x1F1FC0) // red
	draw(dc, boldFont, "\u2715", rect{all.Right - 32, 0, all.Right - 10, headerHeight}, 0x1)
	textColor.Call(dc, 0x101010)
	y := int32(headerHeight + 3)
	for _, a := range list {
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
		hidePopup(wnd)
		return 0
	case 0x0021: // mouse activate: never take focus
		return 3
	case 0x0202: // left click: the X closes, anywhere else opens the history
		x, y := int32(int16(lparam)), int32(int16(lparam>>16))
		if !(y < headerHeight && x > popupWidth-40) {
			// a click on a stopped program offers to start it isolated
			if row := int(y-headerHeight-3) / rowHeight; wnd == popup && y >= headerHeight && row < len(alerts) &&
				alerts[row].kind == "(Process)" {
				target := alerts[row].target
				hidePopup(wnd)
				offerRun(target)
				return 0
			}
			if mainWnd != 0 {
				showHistory()
			} else {
				start(win.System32("notepad.exe"), filepath.Join(dir, "history.log"))
			}
		}
		hidePopup(wnd)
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
	if running == nil {
		d := newDialog("Running programs", pageWidth, pageHeight)
		d.click = func(id uintptr) {
			switch id {
			case 1:
				endSelected()
			case 2:
				endAll()
			}
		}
		listBox = d.add("LISTBOX", "", listStyle|0x80 /* tab stops */, 16, 8, 768, 480, 0)
		tabs := [2]int32{110, 150}
		sendMessage.Call(listBox, 0x192, 2, uintptr(unsafe.Pointer(&tabs[0])))
		sendMessage.Call(listBox, 0x194 /* horizontal extent */, 1400, 0)
		endButton = d.add("BUTTON", "End task", 0, 16, 500, 120, 30, 1)
		endAllButton = d.add("BUTTON", "End all isolated", 0, 146, 500, 150, 30, 2)
		running = d
	}
	listShown = "new"
	refreshList()
	running.show()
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

// createTheme makes the fonts and colours the popups share.
func createTheme() {
	if plainFont != 0 {
		return
	}
	plainFont, boldFont = font(400), font(700)
	headerBrush, _, _ = solidBrush.Call(0x66D9FF) // gold
	bodyBrush, _, _ = solidBrush.Call(0xCCFFFF)   // pale yellow

	accentBrush, _, _ = solidBrush.Call(0xC9731A) // blue
}

func createWindows() {
	createTheme()

	newClass("GswPopup", syscall.NewCallback(popupProc), 0)
	// topmost, no taskbar button, no activation; borderless popup with a thin frame
	popup, _, _ = createWindow.Call(0x8|0x80|0x08000000, uintptr(unsafe.Pointer(win.U("GswPopup"))), 0,
		0x80000000|0x00800000, 0, 0, popupWidth, 100, 0, 0, 0, 0)
	blockedHead, _, _ = solidBrush.Call(0x9E9EFF)  // light red
	blockedBody, _, _ = solidBrush.Call(0xE4E4FF)  // pale red
	redirectHead, _, _ = solidBrush.Call(0xFACE87) // sky blue
	redirectBg, _, _ = solidBrush.Call(0xFFF4DF)   // pale sky blue
	redirectPopup, _, _ = createWindow.Call(0x8|0x80|0x08000000, uintptr(unsafe.Pointer(win.U("GswPopup"))), 0,
		0x80000000|0x00800000, 0, 0, popupWidth, 100, 0, 0, 0, 0)
	networkHead, _, _ = solidBrush.Call(0xC4BBB3) // cloudy gray
	networkBody, _, _ = solidBrush.Call(0xEFEBE8) // pale gray
	networkPopup, _, _ = createWindow.Call(0x8|0x80|0x08000000, uintptr(unsafe.Pointer(win.U("GswPopup"))), 0,
		0x80000000|0x00800000, 0, 0, popupWidth, 100, 0, 0, 0, 0)
	allowedHead, _, _ = solidBrush.Call(0x8FD99A) // green, as 0xBBGGRR
	allowedBody, _, _ = solidBrush.Call(0xDDF6DF) // pale green
	allowedPopup, _, _ = createWindow.Call(0x8|0x80|0x08000000, uintptr(unsafe.Pointer(win.U("GswPopup"))), 0,
		0x80000000|0x00800000, 0, 0, popupWidth, 100, 0, 0, 0, 0)
}
