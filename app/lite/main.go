//go:build windows

// ModernGesWall Lite: a portable edition with no driver. It only limits the programs you
// start from it, using Windows' own restrictions: no administrator rights, low integrity
// and job limits. It needs no installation and no administrator rights.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"gsw/internal/win"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	registerClass = user32.NewProc("RegisterClassExW")
	createWindow  = user32.NewProc("CreateWindowExW")
	defProc       = user32.NewProc("DefWindowProcW")
	getMessage    = user32.NewProc("GetMessageW")
	translate     = user32.NewProc("TranslateMessage")
	dispatch      = user32.NewProc("DispatchMessageW")
	isDialogMsg   = user32.NewProc("IsDialogMessageW")
	postQuit      = user32.NewProc("PostQuitMessage")
	sendMessage   = user32.NewProc("SendMessageW")
	showWindow    = user32.NewProc("ShowWindow")
	setTimer      = user32.NewProc("SetTimer")
	invalidate    = user32.NewProc("InvalidateRect")
	adjustRect    = user32.NewProc("AdjustWindowRect")
	beginPaint    = user32.NewProc("BeginPaint")
	endPaint      = user32.NewProc("EndPaint")
	fillRect      = user32.NewProc("FillRect")
	drawText      = user32.NewProc("DrawTextW")
	loadImage     = user32.NewProc("LoadImageW")
	drawIcon      = user32.NewProc("DrawIconEx")
	loadCursor    = user32.NewProc("LoadCursorW")
	solidBrush    = gdi32.NewProc("CreateSolidBrush")
	createFont    = gdi32.NewProc("CreateFontW")
	selectObject  = gdi32.NewProc("SelectObject")
	textColor     = gdi32.NewProc("SetTextColor")
	bkMode        = gdi32.NewProc("SetBkMode")
	stockObject   = gdi32.NewProc("GetStockObject")

	createRestricted = advapi32.NewProc("CreateRestrictedToken")
	setTokenInfo     = advapi32.NewProc("SetTokenInformation")
	createAsUser     = advapi32.NewProc("CreateProcessAsUserW")
	sddlToSD         = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	getDacl          = advapi32.NewProc("GetSecurityDescriptorDacl")
	createJob        = kernel32.NewProc("CreateJobObjectW")
	setJobInfo       = kernel32.NewProc("SetInformationJobObject")
	queryJob         = kernel32.NewProc("QueryInformationJobObject")
	assignJob        = kernel32.NewProc("AssignProcessToJobObject")
	terminateJob     = kernel32.NewProc("TerminateJobObject")
	resumeThread     = kernel32.NewProc("ResumeThread")
	openFileName     = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW")
)

type rect struct{ Left, Top, Right, Bottom int32 }

type wndClass struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSm                             uintptr
}

type message struct {
	Wnd     uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	X, Y    int32
}

type paintStruct struct {
	DC      uintptr
	Erase   int32
	Paint   rect
	Restore int32
	Inc     int32
	Rgb     [32]byte
}

const (
	width, height = 900, 560
	side          = 200
	navTop, navH  = 80, 40

	wsChild, wsVisible, wsTab = 0x40000000, 0x10000000, 0x00010000

	idBrowse, idRun, idCmd, idEnd = 1, 2, 3, 4
)

var (
	mainWnd, sideBrush, accentBrush, white uintptr
	plain, bold, title                     uintptr

	pages    = []string{"Home", "Running programs", "What Lite protects"}
	current  int
	controls [3][]uintptr
	strict   uintptr // checkbox
	list     uintptr
	note     uintptr // last thing that happened
)

// ---- starting programs ----

type program struct {
	name    string
	job     uintptr
	strict  bool
	started time.Time
}

var running []*program

// limitedToken is a copy of our sign-in without administrator rights, at low or medium
// integrity, and the permissions its processes should be created with.
func limitedToken(low bool) (syscall.Token, *syscall.SecurityAttributes, error) {
	self, _ := syscall.GetCurrentProcess()
	var own syscall.Token
	// duplicate, query, assign, adjust default
	if err := syscall.OpenProcessToken(self, 0x2|0x8|0x1|0x80, &own); err != nil {
		return 0, nil, err
	}
	defer own.Close()
	admins, err := syscall.StringToSid("S-1-5-32-544")
	if err != nil {
		return 0, nil, err
	}
	disable := syscall.SIDAndAttributes{Sid: admins}
	var token syscall.Token
	// DISABLE_MAX_PRIVILEGE | LUA_TOKEN
	if r, _, err := createRestricted.Call(uintptr(own), 0x1|0x4, 1, uintptr(unsafe.Pointer(&disable)),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&token))); r == 0 {
		return 0, nil, err
	}
	user, err := own.GetTokenUser()
	if err != nil {
		return 0, nil, err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return 0, nil, err
	}
	sddl := "D:(A;;GA;;;" + sid + ")(A;;GA;;;SY)"
	var groups [8192]byte
	var got uint32
	if syscall.GetTokenInformation(own, syscall.TokenGroups, &groups[0], uint32(len(groups)), &got) == nil {
		count := *(*uint32)(unsafe.Pointer(&groups[0]))
		first := unsafe.Pointer(&groups[unsafe.Sizeof(uintptr(0))])
		for i := uint32(0); i < count; i++ {
			g := (*syscall.SIDAndAttributes)(unsafe.Add(first, uintptr(i)*unsafe.Sizeof(disable)))
			if g.Attributes&0xC0000000 == 0xC0000000 { // the logon session
				if s, err := g.Sid.String(); err == nil {
					sddl += "(A;;GXGR;;;" + s + ")"
				}
			}
		}
	}
	sa := &syscall.SecurityAttributes{}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	if r, _, err := sddlToSD.Call(uintptr(unsafe.Pointer(win.U(sddl))), 1,
		uintptr(unsafe.Pointer(&sa.SecurityDescriptor)), 0); r == 0 {
		return 0, nil, err
	}
	var present, defaulted int32
	var dacl uintptr
	if r, _, err := getDacl.Call(sa.SecurityDescriptor, uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return 0, nil, err
	}
	owner := user.User.Sid
	level := "S-1-16-8192"
	if low {
		level = "S-1-16-4096"
	}
	integrity, err := syscall.StringToSid(level)
	if err != nil {
		return 0, nil, err
	}
	label := syscall.SIDAndAttributes{Sid: integrity, Attributes: 0x20 /* integrity */}
	// TokenOwner, TokenDefaultDacl, TokenIntegrityLevel
	for _, set := range []struct {
		class uintptr
		data  unsafe.Pointer
		size  uintptr
	}{
		{4, unsafe.Pointer(&owner), unsafe.Sizeof(owner)},
		{6, unsafe.Pointer(&dacl), unsafe.Sizeof(dacl)},
		{25, unsafe.Pointer(&label), unsafe.Sizeof(label) + 12},
	} {
		if r, _, err := setTokenInfo.Call(uintptr(token), set.class, uintptr(set.data), set.size); r == 0 {
			return 0, nil, err
		}
	}
	runtime.KeepAlive(user)
	return token, sa, nil
}

// launch starts path restricted. ui adds the clipboard and window limits, which stop
// programs that sandbox themselves (browsers) from working.
func launch(path string, args []string, low, ui bool) {
	name := filepath.Base(path)
	fail := func(err error) {
		text := err.Error()
		if err == syscall.Errno(740) {
			text = "It needs administrator rights, so Lite cannot run it."
		}
		win.Box(name+" was not started.\n\n"+text, win.IconErr)
	}
	token, sa, err := limitedToken(low)
	if err != nil {
		fail(err)
		return
	}
	defer token.Close()
	defer syscall.LocalFree(syscall.Handle(sa.SecurityDescriptor))
	line := syscall.EscapeArg(path)
	for _, a := range args {
		line += " " + syscall.EscapeArg(a)
	}
	command, err := syscall.UTF16FromString(line)
	if err != nil {
		fail(err)
		return
	}
	si := syscall.StartupInfo{}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	home := os.Getenv("USERPROFILE")
	// CREATE_SUSPENDED | CREATE_NEW_CONSOLE
	if r, _, err := createAsUser.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&command[0])),
		uintptr(unsafe.Pointer(sa)), uintptr(unsafe.Pointer(sa)), 0, 0x4|0x10, 0,
		uintptr(unsafe.Pointer(win.U(home))), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
		fail(err)
		return
	}
	defer syscall.CloseHandle(pi.Process)
	defer syscall.CloseHandle(pi.Thread)
	job, _, err := createJob.Call(0, 0)
	ok := job != 0
	if ok && ui {
		// handles, clipboard both ways, system and display settings, atoms, desktop, exit
		limits := uint32(0xFF)
		r, _, e := setJobInfo.Call(job, 4 /* UI restrictions */, uintptr(unsafe.Pointer(&limits)), 4)
		ok, err = r != 0, e
	}
	if ok {
		r, _, e := assignJob.Call(job, uintptr(pi.Process))
		ok, err = r != 0, e
	}
	if !ok {
		syscall.TerminateProcess(pi.Process, 1)
		fail(err)
		return
	}
	resumeThread.Call(uintptr(pi.Thread))
	running = append(running, &program{name, job, low, time.Now()})
	say(name + " started restricted.")
}

// processes is how many processes are still in the program's job.
func processes(p *program) uint32 {
	var ids struct {
		Assigned, Listed uint32
		Pids             [512]uintptr
	}
	queryJob.Call(p.job, 3 /* process id list */, uintptr(unsafe.Pointer(&ids)), unsafe.Sizeof(ids), 0)
	return ids.Assigned
}

// stillOpen reports another live entry of the same program, which a second start joins.
func stillOpen(name string) bool {
	for _, p := range running {
		if p.name == name && processes(p) > 0 {
			return true
		}
	}
	return false
}

func refresh() {
	var alive []*program
	changed := false
	for _, p := range running {
		if processes(p) > 0 {
			alive = append(alive, p)
			continue
		}
		changed = true
		syscall.CloseHandle(syscall.Handle(p.job))
		if time.Since(p.started) < 4*time.Second && !stillOpen(p.name) {
			say(p.name + " closed at once. If a window is open, another copy took over and it is NOT restricted.")
		}
	}
	running = alive
	if int(count(list)) != len(running) {
		changed = true
	}
	if !changed {
		return
	}
	sendMessage.Call(list, 0x184 /* reset */, 0, 0)
	for _, p := range running {
		kind := "reduced rights"
		if p.strict {
			kind = "strict"
		}
		text := fmt.Sprintf("%s   (%s)", p.name, kind)
		sendMessage.Call(list, 0x180 /* add */, 0, uintptr(unsafe.Pointer(win.U(text))))
	}
	invalidate.Call(mainWnd, 0, 1)
}

func count(box uintptr) uintptr {
	n, _, _ := sendMessage.Call(box, 0x18B, 0, 0)
	return n
}

func say(text string) {
	sendMessage.Call(note, 0x0C /* set text */, 0, uintptr(unsafe.Pointer(win.U(text))))
}

// ---- actions ----

func edgePath() string {
	for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		path := filepath.Join(os.Getenv(v), `Microsoft\Edge\Application\msedge.exe`)
		if _, err := os.Stat(path); err == nil && filepath.IsAbs(path) {
			return path
		}
	}
	return ""
}

func isolatedBrowsing() {
	path := edgePath()
	if path == "" {
		win.Box("Microsoft Edge was not found.", win.IconErr)
		return
	}
	profile := filepath.Join(os.Getenv("LOCALAPPDATA"), "GswLite", "Edge")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	launch(path, []string{"--user-data-dir=" + profile, "--no-first-run"}, false, false)
}

type openName struct {
	Size                uint32
	Owner, Instance     uintptr
	Filter, Custom      *uint16
	MaxCustom, Index    uint32
	File                *uint16
	MaxFile             uint32
	FileTitle           *uint16
	MaxFileTitle        uint32
	InitialDir, Title   *uint16
	Flags               uint32
	FileOffset, FileExt uint16
	DefExt              *uint16
	CustData, Hook      uintptr
	Template            *uint16
	Reserved            uintptr
	Dword, FlagsEx      uint32
}

func chooseProgram() {
	var file [1024]uint16
	filter := []uint16{}
	for _, s := range []string{"Programs", "*.exe"} {
		u, _ := syscall.UTF16FromString(s)
		filter = append(filter, u...)
	}
	filter = append(filter, 0)
	ofn := openName{Owner: mainWnd, Filter: &filter[0], File: &file[0], MaxFile: uint32(len(file)),
		Title: win.U("Run restricted"), Flags: 0x1000 | 0x800 | 0x8 /* must exist, keep folder */}
	ofn.Size = uint32(unsafe.Sizeof(ofn))
	if r, _, _ := openFileName.Call(uintptr(unsafe.Pointer(&ofn))); r == 0 {
		return
	}
	low := isStrict()
	launch(syscall.UTF16ToString(file[:]), nil, low, true)
}

func isStrict() bool {
	r, _, _ := sendMessage.Call(strict, 0xF0 /* get check */, 0, 0)
	return r == 1
}

func endSelected() {
	i, _, _ := sendMessage.Call(list, 0x188 /* selection */, 0, 0)
	if int(int32(i)) < 0 || int(i) >= len(running) {
		win.Box("Select a program first.", win.IconInf)
		return
	}
	running[i].started = time.Time{}
	terminateJob.Call(running[i].job, 1)
}

// ---- window ----

func font(size int, weight uintptr) uintptr {
	f, _, _ := createFont.Call(uintptr(-size), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(win.U("Segoe UI"))))
	return f
}

// modernControls gives buttons and lists the current Windows look.
func modernControls() {
	var ctx struct {
		Size, Flags                    uint32
		Source                         *uint16
		Arch, Lang                     uint16
		Dir, Resource, AppName, Module uintptr
	}
	ctx.Size = uint32(unsafe.Sizeof(ctx))
	ctx.Flags = 0x8
	ctx.Source = win.U(win.System32("shell32.dll"))
	ctx.Resource = 124
	h, _, _ := kernel32.NewProc("CreateActCtxW").Call(uintptr(unsafe.Pointer(&ctx)))
	if h != ^uintptr(0) {
		var cookie uintptr
		kernel32.NewProc("ActivateActCtx").Call(h, uintptr(unsafe.Pointer(&cookie)))
	}
}

func add(page int, class, text string, style uintptr, x, y, w, h int, id uintptr) uintptr {
	c, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(win.U(class))), uintptr(unsafe.Pointer(win.U(text))),
		wsChild|style, uintptr(side+x), uintptr(y), uintptr(w), uintptr(h), mainWnd, id, 0, 0)
	sendMessage.Call(c, 0x30 /* set font */, plain, 1)
	if page >= 0 {
		controls[page] = append(controls[page], c)
	} else {
		showWindow.Call(c, 5)
	}
	return c
}

func showPage(n int) {
	current = n
	for i, group := range controls {
		how := uintptr(0)
		if i == n {
			how = 5
		}
		for _, c := range group {
			showWindow.Call(c, how)
		}
	}
	invalidate.Call(mainWnd, 0, 1)
}

func build() {
	row := func(y int, label, text string, id uintptr) {
		b := add(0, "BUTTON", label, wsTab, 24, y, 220, 48, id)
		sendMessage.Call(b, 0x30, bold, 1)
		add(0, "STATIC", text, 0, 260, y+6, 420, 44, 0)
	}
	row(150, "Isolated Browsing", "Opens Edge with its own profile and without administrator rights. No clipboard or window limits.", idBrowse)
	row(214, "Run a program...", "Runs the program you choose with reduced rights and clipboard and window limits.", idRun)
	row(278, "Command Prompt", "A restricted command line, handy for testing.", idCmd)
	strict = add(0, "BUTTON", "Strict: also block changes to my files (some programs will not start)",
		wsTab|0x3 /* checkbox */, 24, 346, 620, 24, 0)
	sendMessage.Call(strict, 0xF1 /* set check */, 1, 0)

	list = add(1, "LISTBOX", "", wsTab|0x00200000|0x00800000|0x1, 24, 80, 652, 380, 0)
	add(1, "BUTTON", "End program", wsTab, 24, 470, 140, 34, idEnd)

	add(2, "STATIC", "Lite limits programs you start here. It does not:\r\n\r\n"+
		"  •  isolate downloads or scripts by itself\r\n"+
		"  •  stop a program READING your files\r\n"+
		"  •  redirect files or registry changes\r\n"+
		"  •  block the network, screen capture or keyboard reading\r\n"+
		"  •  show blocked alerts or keep a history\r\n\r\n"+
		"Strict mode uses Windows low integrity to stop changes to most of your files and settings. "+
		"Isolated Browsing relies on Edge's own sandbox.\r\n\r\n"+
		"Programs from the Microsoft Store, and programs that hand off to a copy already running, "+
		"may not be restricted.", 0, 24, 80, 640, 400, 0)

	note = add(-1, "STATIC", "Nothing has been started yet.", wsVisible, 24, 522, 660, 32, 0)
}

func text(dc, f uintptr, s string, color uintptr, r rect) {
	selectObject.Call(dc, f)
	textColor.Call(dc, color)
	drawText.Call(dc, uintptr(unsafe.Pointer(win.U(s))), ^uintptr(0), uintptr(unsafe.Pointer(&r)),
		0x4|0x20|0x800 /* centre vertically, one line, no prefix */)
}

func paint(wnd uintptr) {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(wnd, uintptr(unsafe.Pointer(&ps)))
	left := rect{0, 0, side, height}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&left)), sideBrush)
	bkMode.Call(dc, 1)
	module, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	icon, _, _ := loadImage.Call(module, 1, 1 /* icon */, 40, 40, 0x8000 /* shared */)
	drawIcon.Call(dc, 14, 18, icon, 40, 40, 0, 0, 3)
	text(dc, bold, "ModernGesWall", 0xFFFFFF, rect{62, 18, side, 40})
	text(dc, plain, "Lite edition", 0xC0B0A8, rect{62, 40, side, 60})
	for i, name := range pages {
		top := int32(navTop + i*navH)
		if i == current {
			r := rect{0, top, side, top + navH}
			fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), accentBrush)
		}
		text(dc, plain, name, 0xF0E8E4, rect{20, top, side, top + navH})
	}
	text(dc, title, pages[current], 0x37251F, rect{side + 24, 8, width, 56})
	if current == 0 {
		text(dc, title, "Limited protection", 0x0A6CC2, rect{side + 24, 70, width, 100})
		text(dc, plain, "Only programs started from this window are restricted. No driver is loaded.",
			0x37251F, rect{side + 24, 104, width, 126})
		text(dc, plain, fmt.Sprintf("Programs running restricted: %d", len(running)),
			0x37251F, rect{side + 24, 390, width, 412})
	}
}

func wndProc(wnd, msg, wparam, lparam uintptr) uintptr {
	switch msg {
	case 0x000F: // paint
		paint(wnd)
		return 0
	case 0x0202: // left button up
		x, y := int(int16(lparam)), int(int16(lparam>>16))
		if x < side && y >= navTop {
			if i := (y - navTop) / navH; i < len(pages) {
				showPage(i)
			}
		}
		return 0
	case 0x0111: // command
		switch wparam & 0xFFFF {
		case idBrowse:
			isolatedBrowsing()
		case idRun:
			chooseProgram()
		case idCmd:
			launch(win.System32("cmd.exe"), nil, isStrict(), true)
		case idEnd:
			endSelected()
		}
		refresh()
		return 0
	case 0x0113: // timer
		refresh()
		return 0
	case 0x0138: // static and checkbox colours
		bkMode.Call(wparam, 1)
		return white
	case 0x0010: // close
		if len(running) > 0 && win.Box("Programs you started stay restricted, but Lite will no longer list them. Close?",
			win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
			return 0
		}
		postQuit.Call(0)
		return 0
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

func main() {
	runtime.LockOSThread()
	if len(os.Args) > 1 {
		win.Box("Open Lite without arguments: "+strings.Join(os.Args[1:], " "), win.IconInf)
		return
	}
	modernControls()
	white, _, _ = stockObject.Call(0)
	sideBrush, _, _ = solidBrush.Call(0x37251F)
	accentBrush, _, _ = solidBrush.Call(0xC9731A) // blue, as in the full edition
	plain, bold, title = font(16, 400), font(17, 600), font(24, 600)

	module, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	icon, _, _ := loadImage.Call(module, 1, 1, 32, 32, 0x8000)
	cursor, _, _ := loadCursor.Call(0, 32512)
	class := wndClass{WndProc: syscall.NewCallback(wndProc), Instance: module, Icon: icon, Cursor: cursor,
		Background: white, ClassName: win.U("GswLite")}
	class.Size = uint32(unsafe.Sizeof(class))
	registerClass.Call(uintptr(unsafe.Pointer(&class)))
	r := rect{0, 0, width, height}
	const style = 0x00CA0000 | 0x02000000
	adjustRect.Call(uintptr(unsafe.Pointer(&r)), style, 0)
	mainWnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswLite"))),
		uintptr(unsafe.Pointer(win.U("ModernGesWall Lite"))), style, 140, 80,
		uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0, 0, module, 0)
	build()
	showPage(0)
	showWindow.Call(mainWnd, 5)
	setTimer.Call(mainWnd, 1, 1000, 0)

	var m message
	for {
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
			return
		}
		if r, _, _ := isDialogMsg.Call(mainWnd, uintptr(unsafe.Pointer(&m))); r != 0 {
			continue
		}
		translate.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}
