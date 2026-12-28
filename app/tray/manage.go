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

	"gsw/internal/win"
)

var (
	shellBrowse = shell32.NewProc("SHBrowseForFolderW")
	shellPath   = shell32.NewProc("SHGetPathFromIDListW")
	ntQueryEa   = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryEaFile")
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
			if wparam>>16 == 0 {
				d.click(wparam & 0xffff)
			}
			return 0
		case 0x0010: // close: hide
			showWindow.Call(wnd, 0)
			return 0
		}
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

var dialogClass bool

func newDialog(title string, w, h uintptr) *dialog {
	if !dialogClass {
		newClass("GswDialog", syscall.NewCallback(dialogProc), 16 /* button face */)
		dialogClass = true
	}
	d := &dialog{}
	d.wnd, _, _ = createWindow.Call(0, uintptr(unsafe.Pointer(win.U("GswDialog"))), uintptr(unsafe.Pointer(win.U(title))),
		0x00CA0000 /* caption, close, minimize */, 160, 120, w+16, h+39, 0, 0, 0, 0)
	dialogs[d.wnd] = d
	return d
}

func (d *dialog) add(class, text string, style, x, y, w, h, id uintptr) uintptr {
	c, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(win.U(class))), uintptr(unsafe.Pointer(win.U(text))),
		0x40000000|0x10000000|style, x, y, w, h, d.wnd, id, 0, 0)
	sendMessage.Call(c, 0x30, plainFont, 1)
	return c
}

func (d *dialog) show() {
	showWindow.Call(d.wnd, 9)
	foreground.Call(d.wnd)
}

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

// ---- settings ----

var (
	settings         *dialog
	ruleList, netBox [3]uintptr
	clipBox, winBox  uintptr
	otherLines       []string // comments and rules the screen does not edit
	rules            []string // "verb path"
	netModes         = [3]string{"all", "internet", "none"}
)

var verbNames = map[string]string{
	"writable": "Isolated programs may change", "readonly": "Read only", "secret": "Hidden from isolated programs",
	"isolate": "Always run isolated", "reg-writable": "Registry: may change", "reg-secret": "Registry: hidden",
}

func policyPath() string { return filepath.Join(dir, "policy.txt") }

func readPolicy() []string {
	data, err := os.ReadFile(policyPath())
	if err != nil {
		return nil
	}
	text := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
	return strings.Split(strings.TrimRight(text, "\n"), "\n")
}

func splitRule(line string) (verb, arg string) {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t"); i > 0 {
		return line[:i], strings.TrimSpace(line[i:])
	}
	return line, ""
}

func refreshRules() {
	listClear(ruleList[0])
	for _, r := range rules {
		verb, arg := splitRule(r)
		listAdd(ruleList[0], verbNames[verb]+":   "+arg)
	}
	sendMessage.Call(ruleList[0], 0x194, 1400, 0)
}

func loadSettings() {
	rules, otherLines = nil, nil
	net, clip, wins := "internet", true, true
	for _, line := range readPolicy() {
		verb, arg := splitRule(line)
		switch {
		case verb == "net":
			net = arg
		case verb == "clipboard":
			clip = arg != "allow"
		case verb == "windows":
			wins = arg != "allow"
		case verbNames[verb] != "":
			rules = append(rules, verb+" "+arg)
		default:
			otherLines = append(otherLines, line)
		}
	}
	for i, m := range netModes {
		check(netBox[i], m == net)
	}
	check(clipBox, clip)
	check(winBox, wins)
	refreshRules()
}

func word(blocked bool) string {
	if blocked {
		return "block"
	}
	return "allow"
}

func saveSettings() {
	net := "internet"
	for i, m := range netModes {
		if checked(netBox[i]) {
			net = m
		}
	}
	lines := append([]string{}, otherLines...)
	lines = append(lines, "net "+net, "clipboard "+word(checked(clipBox)), "windows "+word(checked(winBox)))
	lines = append(lines, rules...)
	temp := policyPath() + ".new"
	if err := os.WriteFile(temp, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o644); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	// the driver checks the new file before it replaces the old one
	if _, running := readLog(); running && !ctl("apply", temp) {
		os.Remove(temp)
		return
	}
	if err := os.Rename(temp, policyPath()); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	if uiJob != 0 {
		limits := uiLimits()
		setJobInfo.Call(uiJob, 4, uintptr(unsafe.Pointer(&limits)), 4)
	}
	showWindow.Call(settings.wnd, 0)
}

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
	info := browseInfo{Owner: settings.wnd, Name: &name[0], Title: win.U(title), Flags: 0x1 | 0x40}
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

func addRule(verb, path string) {
	if path == "" {
		return
	}
	rules = append(rules, verb+" "+path)
	refreshRules()
}

func settingsClick(id uintptr) {
	switch id {
	case 1:
		addRule("writable", pickFolder("Folder that isolated programs may change"))
	case 2:
		addRule("secret", pickFolder("Folder to hide from isolated programs"))
	case 3:
		addRule("isolate", pickFile("Program that should always run isolated", "Programs (*.exe)", "*.exe"))
	case 4:
		if i := listSelected(ruleList[0]); i >= 0 && i < len(rules) {
			rules = append(rules[:i], rules[i+1:]...)
			refreshRules()
		}
	case 5:
		saveSettings()
	case 6:
		showWindow.Call(settings.wnd, 0)
	}
}

func showSettings() {
	if settings == nil {
		d := newDialog("GSW Settings", 640, 420)
		d.click = settingsClick
		ruleList[0] = d.add("LISTBOX", "", listStyle, 10, 10, 620, 220, 0)
		d.add("BUTTON", "Add writable folder", 0, 10, 238, 150, 28, 1)
		d.add("BUTTON", "Add hidden folder", 0, 166, 238, 150, 28, 2)
		d.add("BUTTON", "Add isolated program", 0, 322, 238, 160, 28, 3)
		d.add("BUTTON", "Remove", 0, 540, 238, 90, 28, 4)
		d.add("STATIC", "Network for isolated programs:", 0, 10, 280, 300, 20, 0)
		labels := [3]string{"Allow all", "Internet only (no local network)", "Block all"}
		x := [3]uintptr{10, 120, 380}
		widths := [3]uintptr{100, 250, 100}
		for i := range netBox {
			style := uintptr(9) // radio button
			if i == 0 {
				style |= 0x20000 // starts the group
			}
			netBox[i] = d.add("BUTTON", labels[i], style, x[i], 302, widths[i], 22, uintptr(10+i))
		}
		clipBox = d.add("BUTTON", "Block the clipboard", 3|0x20000, 10, 334, 300, 22, 20)
		winBox = d.add("BUTTON", "Block access to other programs' windows", 3, 10, 358, 340, 22, 21)
		d.add("BUTTON", "Save and apply", 0, 400, 380, 130, 30, 5)
		d.add("BUTTON", "Cancel", 0, 540, 380, 90, 30, 6)
		settings = d
	}
	loadSettings()
	settings.show()
}

// ---- untrusted files ----

const eaName = "$Kernel.GSW.Untrusted"

func hasLabel(path string) bool {
	if !strings.HasPrefix(path, `\\`) {
		path = `\\?\` + path
	}
	// read extended attributes; do not follow links
	h, err := syscall.CreateFile(win.U(path), 0x8, 7, nil, syscall.OPEN_EXISTING, 0x00200000, 0)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	want := make([]byte, 5+len(eaName)+1) // FILE_GET_EA_INFORMATION
	want[4] = byte(len(eaName))
	copy(want[5:], eaName)
	var out [128]byte
	var iosb [2]uintptr
	status, _, _ := ntQueryEa.Call(uintptr(h), uintptr(unsafe.Pointer(&iosb)), uintptr(unsafe.Pointer(&out[0])),
		unsafe.Sizeof(out), 0, uintptr(unsafe.Pointer(&want[0])), uintptr(len(want)), 0, 1)
	return int32(status) >= 0 && (out[6] != 0 || out[7] != 0) // value length
}

func setLabel(path string, untrusted bool) error {
	var msg struct {
		Command, Untrusted, Length uint32
		Path                       [1024]uint16
	}
	nt, err := syscall.UTF16FromString(`\??\` + path)
	if err != nil || len(nt) > len(msg.Path) {
		return fmt.Errorf("path too long")
	}
	msg.Command, msg.Length = 5, uint32(len(nt)-1)
	if untrusted {
		msg.Untrusted = 1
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
	var out []string
	for _, line := range readPolicy() {
		verb, arg := splitRule(line)
		if verb != "writable" {
			continue
		}
		// expand %NAME% the way gswctl does
		var buf [1024]uint16
		r, _, _ := kernel32.NewProc("ExpandEnvironmentStringsW").Call(uintptr(unsafe.Pointer(win.U(arg))),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if r > 0 && int(r) <= len(buf) {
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
				if hasLabel(p) {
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
		files = d
	}
	files.show()
	scan()
}
