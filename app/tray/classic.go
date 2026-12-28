//go:build windows

// Applications page, isolated browsers, cleared files, access rules from history,
// policy import and export, and the Explorer trust commands.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"gsw/internal/policy"
	"gsw/internal/win"
)

// ---- applications that commonly bring in outside content ----

type knownApp struct{ kind, name, path, browser string }

var knownApps = []knownApp{
	{"Browser", "Microsoft Edge", `%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe`, "edge"},
	{"Browser", "Google Chrome", `%ProgramFiles%\Google\Chrome\Application\chrome.exe`, "chrome"},
	{"Browser", "Google Chrome", `%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe`, "chrome"},
	{"Browser", "Mozilla Firefox", `%ProgramFiles%\Mozilla Firefox\firefox.exe`, "firefox"},
	{"Mail", "Thunderbird", `%ProgramFiles%\Mozilla Thunderbird\thunderbird.exe`, ""},
	{"Mail", "Outlook", `%ProgramFiles%\Microsoft Office\root\Office16\OUTLOOK.EXE`, ""},
	{"Office", "Word", `%ProgramFiles%\Microsoft Office\root\Office16\WINWORD.EXE`, ""},
	{"Office", "Excel", `%ProgramFiles%\Microsoft Office\root\Office16\EXCEL.EXE`, ""},
	{"Reader", "Adobe Acrobat", `%ProgramFiles%\Adobe\Acrobat DC\Acrobat\Acrobat.exe`, ""},
	{"Reader", "SumatraPDF", `%LOCALAPPDATA%\SumatraPDF\SumatraPDF.exe`, ""},
	{"Chat", "Telegram", `%APPDATA%\Telegram Desktop\Telegram.exe`, ""},
	{"Chat", "Skype", `%ProgramFiles(x86)%\Microsoft\Skype for Desktop\Skype.exe`, ""},
	{"Media", "VLC", `%ProgramFiles%\VideoLAN\VLC\vlc.exe`, ""},
	{"Archiver", "7-Zip", `%ProgramFiles%\7-Zip\7zFM.exe`, ""},
	{"Editor", "Notepad", `%SystemRoot%\System32\notepad.exe`, ""},
}

func installed() []knownApp {
	var out []knownApp
	for _, a := range knownApps {
		path := expand(a.path)
		if _, err := os.Stat(path); err == nil && filepath.IsAbs(path) {
			a.path = path
			out = append(out, a)
		}
	}
	return out
}

// isolatedBrowser starts a browser isolated with its own profile, so it runs beside the
// normal one and cannot touch its settings.
func isolatedBrowser(kind, path string) {
	folder := `%LOCALAPPDATA%\GswBrowser\` + kind
	if kind == "edge" {
		folder = `%LOCALAPPDATA%\GswEdge` // the profile earlier builds used
	}
	profile := expand(folder)
	if err := os.MkdirAll(profile, 0o700); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	p := loadPolicy()
	before := p.String()
	app := &p.Apps[p.AddApp("normal", path)]
	app.UI = true // the locks stop a browser's own sandbox from working
	found := false
	for _, r := range app.Rules {
		found = found || r.Verb == "writable" && strings.EqualFold(r.Path, folder)
	}
	if !found {
		app.Rules = append(app.Rules, policy.Rule{Verb: "writable", Path: folder})
	}
	if p.String() != before && !savePolicy(p) {
		return
	}
	if kind == "firefox" {
		ctl("run", path, "-no-remote", "-profile", profile)
	} else {
		ctl("run", path, "--user-data-dir="+profile, "--no-first-run")
	}
}

var (
	apps    *dialog
	appsBox uintptr
	shown   []knownApp
)

func selectedApp() (knownApp, bool) {
	i := listSelected(appsBox)
	if i < 0 || i >= len(shown) {
		win.Box("Select an application first.", win.IconInf)
		return knownApp{}, false
	}
	return shown[i], true
}

func refreshApplications() {
	listClear(appsBox)
	p := loadPolicy()
	shown = installed()
	for _, a := range shown {
		mode := ""
		for _, e := range p.Apps {
			if strings.EqualFold(expand(e.Path), a.path) && e.Mode == "always" {
				mode = "   [always isolated]"
			}
		}
		listAdd(appsBox, a.kind+":  "+a.name+mode)
	}
}

func setMode(a knownApp, mode string) {
	p := loadPolicy()
	p.Apps[p.AddApp(mode, a.path)].Mode = mode
	if savePolicy(p) {
		refreshApplications()
	}
}

func appsClick(id uintptr) {
	switch id {
	case 1:
		if a, ok := selectedApp(); ok {
			if a.browser != "" {
				isolatedBrowser(a.browser, a.path)
			} else {
				ctl("run", a.path)
			}
		}
	case 2:
		if a, ok := selectedApp(); ok && win.Box("Always isolate "+a.name+"?\n\nOn a computer where you run as "+
			"administrator, starting it normally will be blocked, and GSW will offer to start it isolated.",
			win.YesNo|win.IconWrn|win.DefNo) == win.IDYes {
			setMode(a, "always")
		}
	case 3:
		if a, ok := selectedApp(); ok {
			setMode(a, "normal")
		}
	}
}

func showApps() {
	if apps == nil {
		d := newDialog("Applications", pageWidth, pageHeight)
		d.click = appsClick
		d.add("STATIC", "Installed programs that bring in outside content", 0, 16, 8, 600, 20, 0)
		appsBox = d.add("LISTBOX", "", listStyle, 16, 34, 768, 454, 0)
		d.add("BUTTON", "Run isolated", 0, 16, 500, 140, 30, 1)
		d.add("BUTTON", "Always isolate", 0, 166, 500, 140, 30, 2)
		d.add("BUTTON", "Start normally", 0, 316, 500, 140, 30, 3)
		apps = d
	}
	refreshApplications()
	apps.show()
}

// ---- clearing the untrusted files list ----

var cleared map[string]bool

func clearedPath() string { return filepath.Join(dir, "cleared.txt") }

func isCleared(path string) bool {
	if cleared == nil {
		cleared = map[string]bool{}
		data, _ := os.ReadFile(clearedPath())
		for _, line := range strings.Split(string(data), "\n") {
			if line != "" {
				cleared[line] = true
			}
		}
	}
	return cleared[clearedKey(path)]
}

// clearedKey includes the file's time, so a new file under an old name is listed again.
func clearedKey(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return strings.ToLower(path)
	}
	return strings.ToLower(path) + "|" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
}

func saveCleared() {
	var lines []string
	for k := range cleared {
		lines = append(lines, k)
	}
	if err := os.WriteFile(clearedPath(), []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		win.Box(err.Error(), win.IconErr)
	}
}

// clearFiles only empties the list. The files stay untrusted.
func clearFiles() {
	isCleared("")
	for _, f := range found {
		cleared[clearedKey(f)] = true
	}
	saveCleared()
	scan()
}

func showCleared() {
	cleared = map[string]bool{}
	saveCleared()
	scan()
}

// ---- allow something that was blocked ----

// blocked reads the target and kind back out of a history line.
func blocked(line string) (target, kind string) {
	i := strings.Index(line, `BLOCKED access to "`)
	if i < 0 {
		return "", ""
	}
	rest := line[i+len("BLOCKED access to "):]
	q, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return "", ""
	}
	target, _ = strconv.Unquote(q)
	return target, strings.TrimSpace(rest[len(q):])
}

func allowFromHistory(line string) {
	target, kind := blocked(line)
	verb := map[string]string{"(File)": "writable", "(Registry)": "reg-writable"}[kind]
	if i := strings.LastIndex(target, " ["); i > 0 && verb == "reg-writable" {
		target = target[:i] // the operation that was refused
	}
	// this user's own keys are reported under their SID
	if parts := strings.SplitN(target, `\`, 3); len(parts) == 3 && strings.EqualFold(parts[0], "HKU") &&
		strings.HasPrefix(parts[1], "S-1-5-21-") && !strings.HasSuffix(parts[1], "_Classes") {
		target = `HKCU\` + parts[2]
	}
	upper := strings.ToUpper(target)
	ok := verb == "writable" && len(target) > 3 && target[1] == ':' ||
		verb == "reg-writable" && (strings.HasPrefix(upper, `HKLM\`) || strings.HasPrefix(upper, `HKCU\`))
	if !ok {
		win.Box("Select a blocked file or HKLM/HKCU registry line first.", win.IconInf)
		return
	}
	if win.Box("Let EVERY isolated program read and change this?\n\n"+clean(target)+
		"\n\nAnything malicious running isolated will be able to as well.",
		win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	p := loadPolicy()
	p.Global = append(p.Global, policy.Rule{Verb: verb, Path: target})
	if savePolicy(p) {
		note(fmt.Sprintf("rule added: %s %q", verb, target))
		refreshHistory()
	}
}

// offerRun asks about a program that was stopped because it could not be isolated as it was.
func offerRun(path string) {
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return
	}
	if win.Box("This program was stopped because it must run isolated:\n\n"+clean(path)+
		"\n\nStart it isolated, without administrator rights?",
		win.YesNo|win.IconWrn|win.DefNo|0x40000|0x10000 /* on top, in front */) == win.IDYes {
		ctl("run", path)
	}
}

// ---- policy import and export ----

var saveFileName = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetSaveFileNameW")

func exportPolicy() {
	var file [1024]uint16
	copy(file[:], syscall.StringToUTF16("gsw-policy.txt"))
	o := openFile{Owner: mainWnd, File: &file[0], MaxFile: uint32(len(file)), Title: win.U("Export policy"),
		Flags: 0x80000 | 0x2 /* ask before replacing */ | 0x8}
	o.Size = uint32(unsafe.Sizeof(o))
	if r, _, _ := saveFileName.Call(uintptr(unsafe.Pointer(&o))); r == 0 {
		return
	}
	if err := os.WriteFile(syscall.UTF16ToString(file[:]), []byte(loadPolicy().String()), 0o644); err != nil {
		win.Box(err.Error(), win.IconErr)
	}
}

func importPolicy() {
	path := pickFile("Import policy", "Policy files (*.txt)", "*.txt")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	p := policy.Parse(string(data))
	if len(p.Global)+len(p.Apps) == 0 {
		win.Box("That file has no rules in it.", win.IconWrn)
		return
	}
	if win.Box(fmt.Sprintf("Replace your policy with %d rules and %d applications from this file?\n\n"+
		"Only import files you trust.", len(p.Global), len(p.Apps)), win.YesNo|win.IconWrn|win.DefNo) == win.IDYes &&
		savePolicy(p) {
		showSettings()
	}
}

// ---- Explorer commands ----

func markFromExplorer(path string, untrusted bool) {
	if !untrusted && win.Box("Trust this file? It will then run without isolation.\n\n"+clean(path),
		win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	if err := setLabel(path, untrusted); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	word := "trusted"
	if untrusted {
		word = "untrusted"
	}
	note(fmt.Sprintf("marked %s: %q", word, path))
	win.Box("Marked "+word+":\n\n"+clean(path), win.IconInf)
}
