//go:build windows

// The main window: a sidebar and one page at a time.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"gsw/internal/win"
)

const (
	mainWidth, mainHeight     = 1000, 600
	sideWidth, titleHeight    = 200, 56
	navTop, navHeight         = 80, 40
	pageWidth, pageHeight     = mainWidth - sideWidth, mainHeight - titleHeight
	wmPaint, wmClose, wmClick = 0x000F, 0x0010, 0x0202
)

var (
	adjustRect = user32.NewProc("AdjustWindowRect")
	findWindow = user32.NewProc("FindWindowW")
	postMsg    = user32.NewProc("PostMessageW")
	stockObj   = gdi32.NewProc("GetStockObject")

	mainWnd                                      uintptr
	sideBrush, accentBrush, whiteBrush           uintptr
	titleFont, bigFont                           uintptr
	page                                         *dialog // page on screen
	home, history                                *dialog
	homeStatus, homeHint, homeToggle, historyBox uintptr
	homeButtons                                  []uintptr
)

var navItems = []struct {
	label string
	page  func() *dialog
	open  func()
}{
	{"Home", func() *dialog { return home }, showHome},
	{"Applications", func() *dialog { return apps }, showApps},
	{"Running programs", func() *dialog { return running }, showList},
	{"Policy", func() *dialog { return editor }, showEditor},
	{"Settings", func() *dialog { return settings }, showSettings},
	{"Untrusted files", func() *dialog { return files }, showFiles},
	{"Redirected files", func() *dialog { return redirected }, showRedirected},
	{"History", func() *dialog { return history }, showHistory},
}

// modernControls gives buttons and lists the current Windows look. shell32 carries the
// manifest that asks for version 6 of the common controls.
func modernControls() {
	var ctx struct {
		Size, Flags                    uint32
		Source                         *uint16
		Arch, Lang                     uint16
		Dir, Resource, AppName, Module uintptr
	}
	ctx.Size = uint32(unsafe.Sizeof(ctx))
	ctx.Flags = 0x8 // resource name valid
	ctx.Source = win.U(win.System32("shell32.dll"))
	ctx.Resource = 124
	h, _, _ := kernel32.NewProc("CreateActCtxW").Call(uintptr(unsafe.Pointer(&ctx)))
	if h != ^uintptr(0) {
		var cookie uintptr
		kernel32.NewProc("ActivateActCtx").Call(h, uintptr(unsafe.Pointer(&cookie)))
	}
}

func sizedFont(height int, weight uintptr) uintptr {
	f, _, _ := createFont.Call(uintptr(-height), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(win.U("Segoe UI"))))
	return f
}

func createMain() {
	sideBrush, _, _ = solidBrush.Call(0x37251F)   // dark slate, 0xBBGGRR
	accentBrush, _, _ = solidBrush.Call(0xC9731A) // blue
	whiteBrush, _, _ = stockObj.Call(0)
	titleFont, bigFont = sizedFont(24, 600), sizedFont(20, 600)

	newClass("GswMain", syscall.NewCallback(mainProc), whiteBrush)
	r := rect{0, 0, mainWidth, mainHeight}
	const style = 0x00CA0000 | 0x02000000 // caption, close, minimize, clip children
	adjustRect.Call(uintptr(unsafe.Pointer(&r)), style, 0)
	mainWnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswMain"))),
		uintptr(unsafe.Pointer(win.U("GSW"))), style, 140, 80,
		uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0, 0, 0, 0)
}

// present puts one page in the content area.
func present(d *dialog) {
	if page != nil && page != d {
		showWindow.Call(page.wnd, 0)
	}
	if d != running {
		listShown = ""
	}
	page = d
	showWindow.Call(d.wnd, 5)
	showWindow.Call(mainWnd, 9)
	invalidate.Call(mainWnd, 0, 1)
	foreground.Call(mainWnd)
}

func paintMain(wnd uintptr) {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	side := rect{0, 0, sideWidth, mainHeight}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&side)), sideBrush)
	bkMode.Call(dc, 1)
	textColor.Call(dc, 0xFFFFFF)
	draw(dc, titleFont, "GSW", rect{20, 14, sideWidth, 46}, 0)
	textColor.Call(dc, 0xC0B0A8)
	draw(dc, plainFont, "Application isolation", rect{20, 46, sideWidth, 66}, 0)
	title := ""
	for i, item := range navItems {
		top := int32(navTop + i*navHeight)
		selected := page != nil && item.page() == page
		if selected {
			r := rect{0, top, sideWidth, top + navHeight}
			fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), accentBrush)
			title = item.label
		}
		textColor.Call(dc, 0xF0E8E4)
		draw(dc, plainFont, item.label, rect{20, top, sideWidth, top + navHeight}, 0)
	}
	textColor.Call(dc, 0x37251F)
	draw(dc, titleFont, title, rect{sideWidth + 16, 0, mainWidth, titleHeight}, 0)
}

func mainProc(wnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmPaint:
		paintMain(wnd)
		return 0
	case wmClick:
		x, y := int(int16(lparam)), int(int16(lparam>>16))
		if x < sideWidth && y >= navTop {
			if i := (y - navTop) / navHeight; i < len(navItems) {
				navItems[i].open()
			}
		}
		return 0
	case wmClose: // keep running in the tray
		listShown = ""
		showWindow.Call(wnd, 0)
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

// ---- home ----

func homeClick(id uintptr) {
	switch id {
	case 1:
		isolatedEdge()
	case 2:
		runIsolated()
	case 3:
		ctl("run", win.System32("cmd.exe"))
	case 4:
		toggleProtection()
	}
}

func toggleProtection() {
	if protected {
		if win.Box("Stop protection? Isolated programs will no longer be restricted.",
			win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
			return
		}
		fltmc("unload")
	} else if fltmc("load") && !ctl("apply", filepath.Join(dir, "policy.txt")) {
		fltmc("unload")
	}
	poll()
}

func refreshHome() {
	if home == nil {
		return
	}
	status, button := "Protection is off", "Start protection"
	if protected {
		status, button = "Protection is on", "Stop protection"
	}
	if windowText(homeStatus) == status {
		return
	}
	setText(homeStatus, status)
	setText(homeToggle, button)
	for i, b := range homeButtons {
		on := uintptr(0)
		if protected && (i != 0 || edgePath() != "") {
			on = 1
		}
		enableWindow.Call(b, on)
	}
}

func showHome() {
	if home == nil {
		d := newDialog("Home", pageWidth, pageHeight)
		d.click = homeClick
		homeStatus = d.add("STATIC", "", 0, 24, 20, 500, 30, 0)
		sendMessage.Call(homeStatus, 0x30, bigFont, 1)
		homeToggle = d.add("BUTTON", "", 0, 600, 16, 170, 36, 4)
		row := func(y uintptr, label, text string, id uintptr) {
			b := d.add("BUTTON", label, 0, 24, y, 240, 52, id)
			sendMessage.Call(b, 0x30, bigFont, 1)
			d.add("STATIC", text, 0, 284, y+6, 490, 44, 0)
			homeButtons = append(homeButtons, b)
		}
		row(90, "Isolated Browsing", "Opens Edge isolated, with its own profile. Anything it downloads or starts gets the full restrictions.", 1)
		row(166, "Run a program...", "Choose any program to run isolated. You can also right-click a program and choose Run isolated.", 2)
		row(242, "Command Prompt", "An isolated command line, handy for testing your rules.", 3)
		homeHint = d.add("STATIC", "Closing this window leaves GSW running in the notification area.", 0, 24, 500, 700, 20, 0)
		home = d
	}
	setText(homeStatus, "")
	refreshHome()
	home.show()
}

// ---- history ----

func historyPath() string { return filepath.Join(dir, "history.log") }

func refreshHistory() {
	listClear(historyBox)
	data, _ := os.ReadFile(historyPath())
	if len(data) > 1<<18 {
		data = data[len(data)-1<<18:]
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-500; i-- { // newest first
		if s := clean(lines[i]); s != "" {
			listAdd(historyBox, s)
		}
	}
	sendMessage.Call(historyBox, 0x194, 2400, 0)
}

func showHistory() {
	if history == nil {
		d := newDialog("History", pageWidth, pageHeight)
		d.click = func(id uintptr) {
			switch id {
			case 1:
				refreshHistory()
			case 2:
				start(win.System32("notepad.exe"), historyPath())
			case 3:
				var buf [2048]uint16
				if i := listSelected(historyBox); i >= 0 {
					if n, _, _ := sendMessage.Call(historyBox, 0x18A /* length */, uintptr(i), 0); int(n) < len(buf) {
						sendMessage.Call(historyBox, 0x189 /* text */, uintptr(i), uintptr(unsafe.Pointer(&buf[0])))
					}
				}
				allowFromHistory(syscall.UTF16ToString(buf[:]))
			case 4:
				if win.Box("Clear the history?", win.YesNo|win.IconWrn|win.DefNo) == win.IDYes {
					os.Remove(historyPath())
					refreshHistory()
				}
			}
		}
		historyBox = d.add("LISTBOX", "", listStyle, 16, 8, 768, 480, 0)
		d.add("BUTTON", "Refresh", 0, 16, 500, 110, 30, 1)
		d.add("BUTTON", "Open in Notepad", 0, 136, 500, 150, 30, 2)
		d.add("BUTTON", "Allow this...", 0, 296, 500, 130, 30, 3)
		d.add("BUTTON", "Clear history", 0, 654, 500, 130, 30, 4)
		history = d
	}
	refreshHistory()
	history.show()
}
