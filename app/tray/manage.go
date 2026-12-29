//go:build windows

// The Settings and Untrusted files windows.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"gsw/internal/policy"
	"gsw/internal/win"
)

var (
	shellBrowse  = shell32.NewProc("SHBrowseForFolderW")
	shellPath    = shell32.NewProc("SHGetPathFromIDListW")
	enableWindow = user32.NewProc("EnableWindow")
	ntQueryEa    = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryEaFile")
)

type dialog struct {
	wnd   uintptr
	click func(id uintptr)
}

var dialogs = map[uintptr]*dialog{}

func dialogProc(wnd, msg, wparam, lparam uintptr) uintptr {
	if d := dialogs[wnd]; d != nil {
		switch msg {
		case 0x0111: // command
			if wparam>>16 <= 1 { // button clicked or list selection changed
				d.click(wparam & 0xffff)
			}
			return 0
		case 0x0138: // labels, check boxes and radios sit on white
			bkMode.Call(wparam, 1)
			return whiteBrush
		}
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

var dialogClass bool

// newDialog creates a hidden page inside the main window.
func newDialog(title string, w, h uintptr) *dialog {
	if !dialogClass {
		newClass("GswDialog", syscall.NewCallback(dialogProc), whiteBrush)
		dialogClass = true
	}
	d := &dialog{}
	d.wnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswDialog"))), uintptr(unsafe.Pointer(win.U(title))),
		0x40000000|0x02000000 /* child, clip children */, sideWidth, titleHeight, pageWidth, pageHeight, mainWnd, 0, 0, 0)
	dialogs[d.wnd] = d
	return d
}

func (d *dialog) add(class, text string, style, x, y, w, h, id uintptr) uintptr {
	c, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(win.U(class))), uintptr(unsafe.Pointer(win.U(text))),
		0x40000000|0x10000000|style, x, y, w, h, d.wnd, id, 0, 0)
	sendMessage.Call(c, 0x30, plainFont, 1)
	return c
}

func (d *dialog) show() { present(d) }

const listStyle = 0x00800000 | 0x00200000 | 0x00100000 | 0x100 // border, scrollbars, no integral height

func listAdd(list uintptr, s string) {
	sendMessage.Call(list, 0x180, 0, uintptr(unsafe.Pointer(win.U(s))))
}

func listClear(list uintptr) { sendMessage.Call(list, 0x184, 0, 0) }

func listSelected(list uintptr) int {
	i, _, _ := sendMessage.Call(list, 0x188, 0, 0)
	return int(int32(i))
}

func check(box uintptr, on bool) {
	v := uintptr(0)
	if on {
		v = 1
	}
	sendMessage.Call(box, 0xF1, v, 0)
}

func checked(box uintptr) bool {
	r, _, _ := sendMessage.Call(box, 0xF0, 0, 0)
	return r == 1
}

// ---- policy file ----

func policyPath() string { return filepath.Join(dir, "policy.txt") }

func loadPolicy() *policy.Policy {
	data, _ := os.ReadFile(policyPath())
	return policy.Parse(string(data))
}

// savePolicy lets the driver check the new file before it replaces the old one.
func savePolicy(p *policy.Policy) bool {
	temp := policyPath() + ".new"
	if err := os.WriteFile(temp, []byte(p.String()), 0o644); err != nil {
		win.Box(err.Error(), win.IconErr)
		return false
	}
	if _, running := readLog(); running && !ctl("apply", temp) {
		os.Remove(temp)
		return false
	}
	if err := os.Rename(temp, policyPath()); err != nil {
		win.Box(err.Error(), win.IconErr)
		return false
	}
	if uiJob != 0 {
		limits := uiLimits()
		setJobInfo.Call(uiJob, 4, uintptr(unsafe.Pointer(&limits)), 4)
	}
	return true
}

// radios creates one group of radio buttons with ids first, first+1, ...
func radios(d *dialog, labels []string, widths []uintptr, x, y, first uintptr) []uintptr {
	var out []uintptr
	for i, label := range labels {
		style := uintptr(9)
		if i == 0 {
			style |= 0x20000 // starts the group
		}
		out = append(out, d.add("BUTTON", label, style, x, y, widths[i], 22, first+uintptr(i)))
		x += widths[i]
	}
	return out
}

func choose(buttons []uintptr, values []string, value string) {
	for i, b := range buttons {
		check(b, values[i] == value)
	}
}

func chosen(buttons []uintptr, values []string, fallback string) string {
	for i, b := range buttons {
		if checked(b) {
			return values[i]
		}
	}
	return fallback
}

// ---- pickers ----

type browseInfo struct {
	Owner, Root uintptr
	Name, Title *uint16
	Flags       uint32
	Callback    uintptr
	LParam      uintptr
	Image       int32
}

func pickFolder(title string) string {
	var name [260]uint16
	info := browseInfo{Owner: mainWnd, Name: &name[0], Title: win.U(title), Flags: 0x1 | 0x40}
	id, _, _ := shellBrowse.Call(uintptr(unsafe.Pointer(&info)))
	if id == 0 {
		return ""
	}
	defer ole32.NewProc("CoTaskMemFree").Call(id)
	var path [1024]uint16
	if r, _, _ := shellPath.Call(id, uintptr(unsafe.Pointer(&path[0]))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(path[:])
}

func pickFile(title, label, pattern string) string {
	if browsing {
		return ""
	}
	browsing = true
	defer func() { browsing = false }()
	var filter []uint16
	for _, s := range []string{label, pattern} {
		u, _ := syscall.UTF16FromString(s)
		filter = append(filter, u...)
	}
	filter = append(filter, 0)
	var file [1024]uint16
	o := openFile{Filter: &filter[0], File: &file[0], MaxFile: uint32(len(file)), Title: win.U(title),
		Flags: 0x80000 | 0x1000 | 0x4 | 0x8}
	o.Size = uint32(unsafe.Sizeof(o))
	if r, _, _ := openFileName.Call(uintptr(unsafe.Pointer(&o))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(file[:])
}

// ---- global settings ----

var (
	settings                                                 *dialog
	levelButtons, netButtons                                 []uintptr
	clipBox, winBox, redirectBox, msBox, originBox, popupBox uintptr
	lowBox, openBox, copyBox, libBox                         uintptr
	askBox, keyBox, managedNote                              uintptr
	advancedControls                                         []uintptr
	levelValues                                              = []string{"manual", "listed", "all"}
	netValues                                                = []string{"all", "internet", "none"}
)

func settingsClick(id uintptr) {
	switch id {
	case 1:
		p, m := loadPolicy(), managed()
		// what Group Policy sets is shown but not written into the user's file
		if m.Level == nil {
			p.Level = chosen(levelButtons, levelValues, "all")
		}
		if m.Net == nil {
			p.Net = chosen(netButtons, netValues, "internet")
		}
		keep := func(to *bool, box uintptr, set *uint32, inverted bool) {
			if set == nil {
				*to = checked(box) != inverted
			}
		}
		keep(&p.Clipboard, clipBox, m.Clipboard, false)
		keep(&p.Windows, winBox, m.Windows, false)
		keep(&p.Redirect, redirectBox, m.Redirect, false)
		keep(&p.TrustMicrosoft, msBox, m.TrustMicrosoft, false)
		keep(&p.Origins, originBox, m.Origins, false)
		p.LowIntegrity, p.IsolateOnOpen, p.NoCopyMarks = checked(lowBox), checked(openBox), !checked(copyBox)
		p.BlockLibraries = checked(libBox)
		keep(&p.Quiet, popupBox, m.Popups, true)
		keep(&p.KeysAllowed, keyBox, m.Keys, true)
		p.NoAsk = !checked(askBox)
		if savePolicy(p) {
			note := "Settings saved."
			if p.LowIntegrity {
				note += " Low integrity applies to programs started from now on."
				if p.Redirect {
					note += " While it is on, registry changes are blocked instead of redirected."
				}
			}
			win.Box(note, win.IconInf)
		}
	case 2:
		showSettings() // reload
	case 3:
		showEditor()
	case 4:
		showRedirected()
	case 5:
		exportPolicy()
	case 6:
		importPolicy()
	}
}

func showSettings() {
	if settings == nil {
		d := newDialog("Settings", pageWidth, pageHeight)
		d.click = settingsClick
		advanced := func(c uintptr) uintptr {
			advancedControls = append(advancedControls, c)
			return c
		}
		d.add("STATIC", "Security level", 0, 16, 8, 300, 20, 0)
		for i, label := range []string{"Manual: isolate only what I run isolated",
			"Listed: also isolate listed applications", "Full: also isolate untrusted programs (recommended)"} {
			style := uintptr(9)
			if i == 0 {
				style |= 0x20000
			}
			levelButtons = append(levelButtons, d.add("BUTTON", label, style, 26, uintptr(30+24*i), 460, 22, uintptr(10+i)))
		}
		popupBox = d.add("BUTTON", "Show popup notifications (history is always kept)", 3|0x20000, 16, 110, 600, 22, 35)
		askBox = d.add("BUTTON", "Ask to start a program isolated when it has been stopped", 3, 16, 136, 600, 22, 36)
		advanced(d.add("STATIC", "Advanced", 0, 16, 176, 300, 20, 0))
		advanced(d.add("STATIC", "Network for isolated programs", 0, 16, 200, 300, 20, 0))
		netButtons = radios(d, []string{"Allow all", "Internet only", "Block all"}, []uintptr{110, 140, 110}, 26, 222, 20)
		for _, b := range netButtons {
			advanced(b)
		}
		clipBox = advanced(d.add("BUTTON", "Block the clipboard", 3|0x20000, 16, 256, 600, 22, 30))
		winBox = advanced(d.add("BUTTON", "Block access to other programs' windows", 3, 16, 282, 600, 22, 31))
		redirectBox = advanced(d.add("BUTTON", "Redirect file changes to private copies (experimental)", 3, 16, 308, 600, 22, 32))
		msBox = advanced(d.add("BUTTON", "Trust Microsoft-signed downloads (script tools and browsers stay isolated)", 3, 16, 334, 600, 22, 33))
		originBox = advanced(d.add("BUTTON", "Treat internet downloads and USB or network programs as untrusted", 3, 16, 360, 600, 22, 34))
		keyBox = advanced(d.add("BUTTON", "Stop isolated programs from watching the keyboard", 3, 16, 386, 600, 22, 37))
		advanced(d.add("STATIC", "Extra protection", 0, 500, 6, 290, 20, 0))
		lowBox = advanced(d.add("BUTTON", "Run isolated at low integrity", 3|0x20000, 500, 28, 290, 20, 38))
		openBox = advanced(d.add("BUTTON", "Isolate apps that open downloads", 3, 500, 48, 290, 20, 39))
		copyBox = advanced(d.add("BUTTON", "Keep copies of downloads untrusted", 3, 500, 68, 290, 20, 40))
		libBox = advanced(d.add("BUTTON", "Block downloaded libraries", 3, 500, 88, 290, 20, 41))
		advanced(d.add("BUTTON", "Export policy...", 0, 16, 416, 150, 30, 5))
		advanced(d.add("BUTTON", "Import policy...", 0, 176, 416, 150, 30, 6))
		managedNote = d.add("STATIC", "", 0, 16, 450, 760, 20, 0)
		d.add("BUTTON", "Save and apply", 0, 16, 500, 150, 30, 1)
		d.add("BUTTON", "Undo changes", 0, 176, 500, 150, 30, 2)
		settings = d
	}
	p, m := effective(), managed()
	choose(levelButtons, levelValues, p.Level)
	choose(netButtons, netValues, p.Net)
	check(clipBox, p.Clipboard)
	check(winBox, p.Windows)
	check(redirectBox, p.Redirect)
	check(msBox, p.TrustMicrosoft)
	check(originBox, p.Origins)
	check(popupBox, !p.Quiet)
	check(askBox, !p.NoAsk)
	check(keyBox, !p.KeysAllowed)
	check(lowBox, p.LowIntegrity)
	check(openBox, p.IsolateOnOpen)
	check(copyBox, !p.NoCopyMarks)
	check(libBox, p.BlockLibraries)
	locked := false
	lock := func(set *uint32, controls ...uintptr) {
		enable := uintptr(1)
		if set != nil {
			enable, locked = 0, true
		}
		for _, c := range controls {
			enableWindow.Call(c, enable)
		}
	}
	lock(m.Level, levelButtons...)
	lock(m.Net, netButtons...)
	lock(m.Clipboard, clipBox)
	lock(m.Windows, winBox)
	lock(m.Redirect, redirectBox)
	lock(m.TrustMicrosoft, msBox)
	lock(m.Origins, originBox)
	lock(m.Popups, popupBox)
	lock(m.Keys, keyBox)
	note := ""
	if locked {
		note = "Greyed-out settings are managed by Group Policy."
	}
	setText(managedNote, note)
	showAdvancedSettings()
	settings.show()
}

func showAdvancedSettings() {
	visible := uintptr(0)
	if advancedOn() {
		visible = 5
	}
	for _, c := range advancedControls {
		showWindow.Call(c, visible)
	}
}

// ---- policy editor ----

var (
	editor                                         *dialog
	appList, ruleList, rulePath, titleLabel, uiBox uintptr
	modeButtons, appNet, permButtons, kindButtons  []uintptr
	draft                                          *policy.Policy
	current                                        int // 0 = all programs, else application current-1
	modeValues                                     = []string{"normal", "always", "never"}
	appNetValues                                   = []string{"", "all", "internet", "none"}
	permValues                                     = []string{"allow", "readonly", "deny", "redirect"}
	kindValues                                     = []string{"file", "reg", "pipe"}
	verbLabel                                      = map[string]string{
		"writable": "Allow", "readonly": "Read only", "secret": "Deny", "redirect-path": "Redirect",
		"reg-writable": "Allow", "reg-readonly": "Read only", "reg-secret": "Deny", "pipe-secret": "Deny",
	}
)

func rulesOf() *[]policy.Rule {
	if current == 0 || current > len(draft.Apps) {
		return &draft.Global
	}
	return &draft.Apps[current-1].Rules
}

func refreshRules() {
	listClear(ruleList)
	for _, r := range *rulesOf() {
		kind := "File"
		if strings.HasPrefix(r.Verb, "reg-") {
			kind = "Registry"
		} else if r.Verb == "pipe-secret" {
			kind = "Named pipe"
		}
		listAdd(ruleList, verbLabel[r.Verb]+"  |  "+kind+"  |  "+r.Path)
	}
	sendMessage.Call(ruleList, 0x194, 1400, 0)
}

func setText(c uintptr, s string) {
	sendMessage.Call(c, 0x000C, 0, uintptr(unsafe.Pointer(win.U(s))))
}

// showSelection fills the right-hand side for the chosen entry.
func showSelection() {
	enable := uintptr(0)
	title, mode, net := "Rules for all isolated programs", "", "-"
	if current > 0 && current <= len(draft.Apps) {
		a := draft.Apps[current-1]
		enable, title, mode, net = 1, a.Path, a.Mode, a.Net
	}
	setText(titleLabel, title)
	for _, b := range append(append([]uintptr{}, modeButtons...), appNet...) {
		enableWindow.Call(b, enable)
	}
	choose(modeButtons, modeValues, mode)
	choose(appNet, appNetValues, net)
	enableWindow.Call(uiBox, enable)
	check(uiBox, enable == 1 && draft.Apps[current-1].UI)
	refreshRules()
}

func refreshApps() {
	listClear(appList)
	listAdd(appList, "All isolated programs")
	for _, a := range draft.Apps {
		listAdd(appList, filepath.Base(a.Path))
	}
	sendMessage.Call(appList, 0x186, uintptr(current), 0)
	showSelection()
}

func windowText(c uintptr) string {
	var buf [1024]uint16
	sendMessage.Call(c, 0x000D /* get text */, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	return strings.TrimSpace(syscall.UTF16ToString(buf[:]))
}

func addRule() {
	path := strings.Trim(windowText(rulePath), `"`)
	perm := chosen(permButtons, permValues, "deny")
	kind := chosen(kindButtons, kindValues, "file")
	reg := kind == "reg"
	if path == "" || strings.ContainsAny(path, "\r\n") {
		win.Box("Enter a path first.", win.IconInf)
		return
	}
	verb := map[string]string{"allow": "writable", "readonly": "readonly", "deny": "secret", "redirect": "redirect-path"}[perm]
	if kind == "pipe" {
		if perm != "deny" || strings.HasPrefix(path, `\`) {
			win.Box("Enter just the pipe's name and choose Deny. Pipes are open unless denied.", win.IconInf)
			return
		}
		verb = "pipe-secret"
	} else if reg {
		upper := strings.ToUpper(path)
		if !strings.HasPrefix(upper, `HKLM\`) && !strings.HasPrefix(upper, `HKCU\`) {
			win.Box(`Registry paths start with HKLM\ or HKCU\`, win.IconInf)
			return
		}
		if perm == "redirect" {
			win.Box("Registry redirection is not available yet.", win.IconInf)
			return
		}
		verb = "reg-" + verb
	} else if !strings.HasPrefix(path, "%") && (len(path) < 3 || path[1] != ':') {
		win.Box(`File paths look like C:\folder or %USERPROFILE%\folder`, win.IconInf)
		return
	}
	list := rulesOf()
	*list = append(*list, policy.Rule{Verb: verb, Path: path})
	setText(rulePath, "")
	refreshRules()
}

func editorClick(id uintptr) {
	switch {
	case id == 1: // selection changed
		if i := listSelected(appList); i >= 0 {
			current = i
			showSelection()
		}
	case id == 2:
		path := pickFile("Choose an application", "Programs (*.exe)", "*.exe")
		if path != "" {
			current = draft.AddApp("always", path) + 1
			refreshApps()
		}
	case id == 3:
		if current > 0 && current <= len(draft.Apps) {
			draft.Apps = append(draft.Apps[:current-1], draft.Apps[current:]...)
			current = 0
			refreshApps()
		}
	case id == 4:
		if path := pickFolder("Folder for the rule"); path != "" {
			setText(rulePath, path)
		}
	case id == 5:
		if path := pickFile("File for the rule", "All files", "*.*"); path != "" {
			setText(rulePath, path)
		}
	case id == 6:
		addRule()
	case id == 7:
		list := rulesOf()
		if i := listSelected(ruleList); i >= 0 && i < len(*list) {
			*list = append((*list)[:i], (*list)[i+1:]...)
			refreshRules()
		}
	case id == 8:
		if savePolicy(draft) {
			win.Box("Policy saved.", win.IconInf)
		}
	case id == 9:
		showEditor() // reload
	case id == 10 && current > 0 && current <= len(draft.Apps):
		draft.Apps[current-1].UI = checked(uiBox)
	case current > 0 && current <= len(draft.Apps) && id >= 30 && id < 40:
		a := &draft.Apps[current-1]
		a.Mode = chosen(modeButtons, modeValues, a.Mode)
		a.Net = chosen(appNet, appNetValues, a.Net)
	}
}

func showEditor() {
	if editor == nil {
		d := newDialog("GSW Policy editor", 780, 520)
		d.click = editorClick
		d.add("STATIC", "Applications", 0, 10, 10, 200, 20, 0)
		appList = d.add("LISTBOX", "", listStyle|0x1 /* notify */, 10, 32, 240, 400, 1)
		d.add("BUTTON", "Add application", 0, 10, 440, 140, 28, 2)
		d.add("BUTTON", "Remove", 0, 156, 440, 94, 28, 3)
		titleLabel = d.add("STATIC", "", 0x4000 /* end ellipsis */, 262, 10, 508, 20, 0)
		d.add("STATIC", "Start:", 0, 262, 40, 60, 20, 0)
		modeButtons = radios(d, []string{"Normal", "Always isolated", "Never isolate"}, []uintptr{90, 140, 130}, 326, 38, 30)
		d.add("STATIC", "Network:", 0, 262, 68, 60, 20, 0)
		appNet = radios(d, []string{"Default", "All", "Internet only", "None"}, []uintptr{90, 60, 130, 70}, 326, 66, 33)
		ruleList = d.add("LISTBOX", "", listStyle, 262, 100, 508, 220, 0)
		d.add("STATIC", "New rule", 0x20000, 262, 330, 200, 20, 0)
		permButtons = radios(d, []string{"Allow", "Read only", "Deny", "Redirect"}, []uintptr{80, 110, 70, 100}, 262, 352, 40)
		kindButtons = radios(d, []string{"File or folder", "Registry key", "Named pipe"}, []uintptr{130, 130, 120}, 262, 378, 44)
		rulePath = d.add("EDIT", "", 0x00800000|0x80 /* border, scroll */ |0x20000, 262, 408, 508, 26, 0)
		d.add("BUTTON", "Folder...", 0, 262, 442, 90, 28, 4)
		d.add("BUTTON", "File...", 0, 358, 442, 80, 28, 5)
		d.add("BUTTON", "Add rule", 0, 560, 442, 100, 28, 6)
		d.add("BUTTON", "Remove rule", 0, 666, 442, 104, 28, 7)
		d.add("BUTTON", "Save and apply", 0, 540, 482, 130, 30, 8)
		d.add("BUTTON", "Undo", 0, 680, 482, 90, 30, 9)
		uiBox = d.add("BUTTON", "Allow clipboard and windows", 3|0x20000, 262, 486, 260, 22, 10)
		choose(permButtons, permValues, "deny")
		choose(kindButtons, kindValues, "file")
		editor = d
	}
	draft, current = loadPolicy(), 0
	refreshApps()
	editor.show()
}

// ---- redirected files ----

var (
	redirected     *dialog
	redirectedList uintptr
	copies         []string
)

func storePath() string { return filepath.Join(os.Getenv("LOCALAPPDATA"), "GswRedirect") }

func scanRedirected() {
	copies = nil
	listClear(redirectedList)
	root := storePath()
	filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() && len(copies) < 5000 {
			copies = append(copies, p)
			listAdd(redirectedList, clean(strings.TrimPrefix(p, root)))
		}
		return nil // links are never followed
	})
	sendMessage.Call(redirectedList, 0x194, 1800, 0)
}

func redirectedClick(id uintptr) {
	switch id {
	case 1:
		i := listSelected(redirectedList)
		if i < 0 || i >= len(copies) {
			win.Box("Select a file first.", win.IconInf)
			return
		}
		path := copies[i]
		if win.Box("Delete this private copy?\n\n"+clean(path), win.YesNo|win.IconWrn|win.DefNo) == win.IDYes {
			if err := deleteCopy(path); err != nil {
				win.Box(err.Error(), win.IconErr)
			}
			scanRedirected()
		}
	case 2:
		if win.Box("Delete ALL private copies? Changes made by isolated programs will be lost.",
			win.YesNo|win.IconWrn|win.DefNo) == win.IDYes {
			for _, path := range append([]string{}, copies...) {
				deleteCopy(path)
			}
			scanRedirected()
		}
	case 3:
		scanRedirected()
	}
}

func showRedirected() {
	if redirected == nil {
		d := newDialog("GSW Redirected files", 720, 360)
		d.click = redirectedClick
		d.add("STATIC", "Private copies kept in "+storePath(), 0x4000, 10, 10, 700, 20, 0)
		redirectedList = d.add("LISTBOX", "", listStyle, 10, 34, 700, 276, 0)
		d.add("BUTTON", "Delete selected", 0, 10, 320, 140, 30, 1)
		d.add("BUTTON", "Delete all", 0, 156, 320, 110, 30, 2)
		d.add("BUTTON", "Refresh", 0, 620, 320, 90, 30, 3)
		redirected = d
	}
	redirected.show()
	scanRedirected()
}

// ---- untrusted files ----

const eaName = "$Kernel.GSW.Untrusted"

// labelValue is 0 (trusted), 1 (from an isolated program), 2 (verified Microsoft), 3 (by hand)
// or 4 (verified as from a trusted publisher).
func labelValue(path string) byte {
	if !strings.HasPrefix(path, `\\`) {
		path = `\\?\` + path
	}
	// read extended attributes; do not follow links
	h, err := syscall.CreateFile(win.U(path), 0x8, 7, nil, syscall.OPEN_EXISTING, 0x00200000, 0)
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(h)
	want := make([]byte, 5+len(eaName)+1) // FILE_GET_EA_INFORMATION
	want[4] = byte(len(eaName))
	copy(want[5:], eaName)
	var out [128]byte
	var iosb [2]uintptr
	status, _, _ := ntQueryEa.Call(uintptr(h), uintptr(unsafe.Pointer(&iosb)), uintptr(unsafe.Pointer(&out[0])),
		unsafe.Sizeof(out), 0, uintptr(unsafe.Pointer(&want[0])), uintptr(len(want)), 0, 1)
	value := 8 + int(out[5]) + 1 // FILE_FULL_EA_INFORMATION: header, name, NUL, value
	if int32(status) < 0 || (out[6] == 0 && out[7] == 0) || value >= len(out) {
		return 0
	}
	return out[value]
}

// hasLabel reports whether the file counts as untrusted.
func hasLabel(path string) bool {
	v := labelValue(path)
	if v != 2 && v != 4 {
		return v != 0
	}
	p := effective()
	return !(v == 2 && p.TrustMicrosoft) && !(v == 4 && len(p.Publishers) > 0)
}

var (
	finalPath = kernel32.NewProc("GetFinalPathNameByHandleW")
	setByID   = kernel32.NewProc("SetFileInformationByHandle")
)

// openSelf opens a file or folder itself, not what a link at that name points to.
func openSelf(path string, access uint32) (syscall.Handle, error) {
	return syscall.CreateFile(win.U(path), access, 7, nil, syscall.OPEN_EXISTING,
		0x00200000|0x02000000 /* open reparse point, backup semantics */, 0)
}

func nameOf(h syscall.Handle, flags uintptr) (string, error) {
	var buf [2048]uint16
	n, _, err := finalPath.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), flags)
	if n == 0 || int(n) >= len(buf) {
		return "", err
	}
	return strings.TrimPrefix(syscall.UTF16ToString(buf[:n]), `\\?\`), nil
}

// devicePath refuses a path that leads through a link somewhere else.
func devicePath(path string) (string, error) {
	h, err := openSelf(path, 0x80 /* read attributes */)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	real, err := nameOf(h, 0)
	if err != nil || !strings.EqualFold(real, path) {
		return "", fmt.Errorf("%s leads through a link; not changed", clean(path))
	}
	return nameOf(h, 2 /* \Device\... form */)
}

// deleteCopy deletes one file in the store, by handle, only if it really is in the store.
func deleteCopy(path string) error {
	rootHandle, err := openSelf(storePath(), 0x80)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(rootHandle)
	root, err := nameOf(rootHandle, 0)
	if err != nil {
		return err
	}
	h, err := openSelf(path, 0x10000|0x80 /* delete */)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	real, err := nameOf(h, 0)
	if err != nil || !strings.EqualFold(real, root+strings.TrimPrefix(path, storePath())) {
		return fmt.Errorf("%s leads out of the store; not deleted", clean(path))
	}
	gone := int32(1)
	if ok, _, err := setByID.Call(uintptr(h), 4 /* disposition */, uintptr(unsafe.Pointer(&gone)), 1); ok == 0 {
		return err
	}
	return nil
}

func setLabel(path string, untrusted bool) error {
	var msg struct {
		Command, Untrusted, Length uint32
		Path                       [1024]uint16
	}
	device, err := devicePath(path)
	if err != nil {
		return err
	}
	nt, err := syscall.UTF16FromString(device)
	if err != nil || len(nt) > len(msg.Path) {
		return fmt.Errorf("path too long")
	}
	msg.Command, msg.Length = 5, uint32(len(nt)-1)
	if untrusted {
		msg.Untrusted = 3 // by hand: never trusted again for its signature
	}
	copy(msg.Path[:], nt)
	var port syscall.Handle
	hr, _, _ := connect.Call(uintptr(unsafe.Pointer(win.U(`\GswPort`))), 0, 0, 0, 0, uintptr(unsafe.Pointer(&port)))
	if int32(hr) < 0 {
		return fmt.Errorf("the driver is not running")
	}
	defer syscall.CloseHandle(port)
	var got uint32
	hr, _, _ = send.Call(uintptr(port), uintptr(unsafe.Pointer(&msg)), unsafe.Sizeof(msg), 0, 0, uintptr(unsafe.Pointer(&got)))
	if int32(hr) < 0 {
		return fmt.Errorf("driver error 0x%08x", uint32(hr))
	}
	return nil
}

var (
	files      *dialog
	fileList   uintptr
	fileStatus uintptr
	found      []string
)

// writableFolders are the places isolated programs can create files.
func writableFolders() []string {
	p := loadPolicy()
	rules := append([]policy.Rule{}, p.Global...)
	for _, a := range p.Apps {
		rules = append(rules, a.Rules...)
	}
	out := []string{storePath()}
	for _, r := range rules {
		if r.Verb != "writable" {
			continue
		}
		// expand %NAME% the way gswctl does
		var buf [1024]uint16
		n, _, _ := kernel32.NewProc("ExpandEnvironmentStringsW").Call(uintptr(unsafe.Pointer(win.U(r.Path))),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && int(n) <= len(buf) {
			out = append(out, syscall.UTF16ToString(buf[:]))
		}
	}
	return out
}

func showFound() {
	listClear(fileList)
	for _, f := range found {
		listAdd(fileList, clean(f))
	}
	sendMessage.Call(fileList, 0x194, 1800, 0)
}

func scan() {
	found = nil
	seen, limit := 0, 20000
	for _, root := range writableFolders() {
		filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: skip
			}
			if seen >= limit {
				return filepath.SkipAll
			}
			if e.Type().IsRegular() {
				seen++
				if hasLabel(p) && !isCleared(p) {
					found = append(found, p)
				}
			}
			return nil
		})
	}
	showFound()
	text := fmt.Sprintf("%d untrusted file(s) among %d checked in writable folders.", len(found), seen)
	if seen >= limit {
		text += " Stopped at the limit."
	}
	sendMessage.Call(fileStatus, 0x000C /* set text */, 0, uintptr(unsafe.Pointer(win.U(text))))
}

func filesClick(id uintptr) {
	switch id {
	case 1:
		i := listSelected(fileList)
		if i < 0 || i >= len(found) {
			win.Box("Select a file first.", win.IconInf)
			return
		}
		path := found[i]
		if win.Box("Trust this file? It will then run without isolation.\n\n"+clean(path),
			win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
			return
		}
		if err := setLabel(path, false); err != nil {
			win.Box(err.Error(), win.IconErr)
			return
		}
		note(fmt.Sprintf("marked trusted: %q", path))
		scan()
	case 2:
		path := pickFile("File to mark as untrusted", "All files", "*.*")
		if path == "" {
			return
		}
		if err := setLabel(path, true); err != nil {
			win.Box(err.Error(), win.IconErr)
			return
		}
		note(fmt.Sprintf("marked untrusted: %q", path))
		if !hasLabel(path) {
			win.Box("The label did not stick. This works on NTFS drives only.", win.IconWrn)
			return
		}
		scan()
		for _, f := range found {
			if strings.EqualFold(f, path) {
				return
			}
		}
		found = append(found, path) // outside the scanned folders
		showFound()
	case 3:
		scan()
	case 4:
		clearFiles()
	case 5:
		showCleared()
	}
}

func showFiles() {
	if files == nil {
		d := newDialog("GSW Untrusted files", 720, 360)
		d.click = filesClick
		fileList = d.add("LISTBOX", "", listStyle, 10, 10, 700, 280, 0)
		fileStatus = d.add("STATIC", "", 0, 10, 296, 700, 20, 0)
		d.add("BUTTON", "Mark trusted", 0, 10, 322, 130, 30, 1)
		d.add("BUTTON", "Mark a file untrusted...", 0, 146, 322, 190, 30, 2)
		d.add("BUTTON", "Rescan", 0, 620, 322, 90, 30, 3)
		d.add("BUTTON", "Clear all", 0, 346, 322, 110, 30, 4)
		d.add("BUTTON", "Show cleared", 0, 462, 322, 130, 30, 5)
		files = d
	}
	files.show()
	scan()
}
