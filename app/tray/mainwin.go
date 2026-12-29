//go:build windows

// The main window: a sidebar and one page at a time.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	grouping "gsw/internal/history"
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
	homeInfo                                     uintptr
	homeButtons                                  []uintptr
)

type navItem struct {
	label    string
	page     func() *dialog
	open     func()
	advanced bool
}

var navItems []navItem

func init() { // here, because the pages refer back to the list
	navItems = []navItem{
		{"Home", func() *dialog { return home }, showHome, false},
		{"Applications", func() *dialog { return apps }, showApps, false},
		{"Running programs", func() *dialog { return running }, showList, false},
		{"History", func() *dialog { return history }, showHistory, false},
		{"Settings", func() *dialog { return settings }, showSettings, false},
		{"Rule library", func() *dialog { return library }, showLibrary, false},
		{"Policy rules", func() *dialog { return editor }, showEditor, true},
		{"Trust rules", func() *dialog { return trust }, showTrust, true},
		{"Untrusted files", func() *dialog { return files }, showFiles, true},
		{"Redirected files", func() *dialog { return redirected }, showRedirected, true},
	}
}

// Everyday pages are always listed. The rest appear when "Advanced" is switched on.
func advancedPath() string { return filepath.Join(dir, "advanced.txt") }

func advancedOn() bool {
	_, err := os.Stat(advancedPath())
	return err == nil
}

func visibleNav() []navItem {
	on := advancedOn()
	var out []navItem
	for _, item := range navItems {
		if on || !item.advanced {
			out = append(out, item)
		}
	}
	return out
}

const toggleTop = mainHeight - 50

func toggleAdvanced() {
	if advancedOn() {
		os.Remove(advancedPath())
		for _, item := range navItems {
			if item.advanced && item.page() != nil && item.page() == page {
				showHome()
			}
		}
	} else if err := os.WriteFile(advancedPath(), []byte("on\r\n"), 0o644); err != nil {
		win.Box(err.Error(), win.IconErr)
	}
	if page == settings && settings != nil {
		showAdvancedSettings()
	}
	invalidate.Call(mainWnd, 0, 1)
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
	sideBrush, _, _ = solidBrush.Call(0x37251F) // dark slate, 0xBBGGRR
	whiteBrush, _, _ = stockObj.Call(0)
	titleFont, bigFont = sizedFont(24, 600), sizedFont(20, 600)

	newClass("GswMain", syscall.NewCallback(mainProc), whiteBrush)
	r := rect{0, 0, mainWidth, mainHeight}
	const style = 0x00CA0000 | 0x02000000 // caption, close, minimize, clip children
	adjustRect.Call(uintptr(unsafe.Pointer(&r)), style, 0)
	mainWnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswMain"))),
		uintptr(unsafe.Pointer(win.U("ModernGesWall"))), style, 140, 80,
		uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0, 0, 0, 0)
	sendMessage.Call(mainWnd, 0x80 /* set icon */, 0, logo(1, 16))
	sendMessage.Call(mainWnd, 0x80, 1, logo(1, 32))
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
	drawLogo(dc, 14, 18, 40)
	draw(dc, boldFont, "ModernGesWall", rect{62, 18, sideWidth, 40}, 0)
	textColor.Call(dc, 0xC0B0A8)
	draw(dc, plainFont, "App isolation", rect{62, 40, sideWidth, 60}, 0)
	title := ""
	for _, item := range navItems {
		if page != nil && item.page() == page {
			title = item.label
		}
	}
	toggle := "Show advanced"
	if advancedOn() {
		toggle = "Hide advanced"
	}
	draw(dc, plainFont, toggle, rect{20, toggleTop, sideWidth, toggleTop + navHeight}, 0)
	for i, item := range visibleNav() {
		top := int32(navTop + i*navHeight)
		selected := page != nil && item.page() == page
		if selected {
			r := rect{0, top, sideWidth, top + navHeight}
			fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), accentBrush)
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
		if x < sideWidth && y >= toggleTop {
			toggleAdvanced()
		} else if x < sideWidth && y >= navTop {
			if items, i := visibleNav(), (y-navTop)/navHeight; i < len(items) {
				items[i].open()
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
	status, button, info := "Protection is off", "Start protection", "Programs are not being isolated."
	if protected {
		status, button = "Protection is on", "Stop protection"
		info = fmt.Sprintf("Programs running isolated: %d", len(isolatedPids()))
	}
	if windowText(homeInfo) != info {
		setText(homeInfo, info)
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
		homeStatus = d.add("STATIC", "", 0, 24, 14, 500, 28, 0)
		homeInfo = d.add("STATIC", "", 0, 24, 46, 500, 20, 0)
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
		homeHint = d.add("STATIC", "Closing this window leaves ModernGesWall running in the notification area.", 0, 24, 500, 700, 20, 0)
		home = d
	}
	setText(homeStatus, "")
	refreshHome()
	home.show()
}

// ---- history ----

var (
	networkButton uintptr
	networkOnly   bool
)

func historyPath() string { return filepath.Join(dir, "history.log") }

func refreshHistory() {
	listClear(historyBox)
	data, _ := os.ReadFile(historyPath())
	if len(data) > 1<<18 {
		data = data[len(data)-1<<18:]
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	only := ""
	if networkOnly {
		only = "(Network)"
	}
	for _, s := range grouping.Group(lines, only, 500) {
		listAdd(historyBox, clean(s))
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
			case 5:
				networkOnly = !networkOnly
				label := "Network only"
				if networkOnly {
					label = "Show everything"
				}
				setText(networkButton, label)
				refreshHistory()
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
		networkButton = d.add("BUTTON", "Network only", 0, 436, 500, 150, 30, 5)
		networkOnly = false
		history = d
	}
	refreshHistory()
	history.show()
}
