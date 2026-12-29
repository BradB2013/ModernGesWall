package policy

// Preset is a ready-made application entry the user can browse and import. None of them
// applies until imported. Paths use %VARIABLES%; Programs lists where the program may be.
type Preset struct {
	Name, About string
	Programs    []string
	Net         string // "" means the default
	UI          bool
	Rules       []Rule
}

func allow(paths ...string) []Rule {
	var out []Rule
	for _, p := range paths {
		verb := "writable"
		if len(p) > 5 && p[:5] == `HKCU\` {
			verb = "reg-writable"
		}
		out = append(out, Rule{verb, p})
	}
	return out
}

// both folders a 64-bit or 32-bit program may be installed in
func installed(path string) []string {
	return []string{`%ProgramW6432%\` + path, `%ProgramFiles(x86)%\` + path}
}

// Library is the list shown to the user, in order.
var Library = []Preset{
	{Name: "Mozilla Firefox", About: "Starts isolated; keeps its own profile.", UI: true,
		Programs: installed(`Mozilla Firefox\firefox.exe`),
		Rules:    allow(`%APPDATA%\Mozilla`, `%LOCALAPPDATA%\Mozilla`, `HKCU\Software\Mozilla`)},
	{Name: "Google Chrome", About: "Starts isolated; keeps its own profile.", UI: true,
		Programs: installed(`Google\Chrome\Application\chrome.exe`),
		Rules:    allow(`%LOCALAPPDATA%\Google\Chrome\User Data`, `HKCU\Software\Google\Chrome`)},
	{Name: "Mozilla Thunderbird", About: "Mail starts isolated, so attachments do too.", UI: true,
		Programs: installed(`Mozilla Thunderbird\thunderbird.exe`),
		Rules:    allow(`%APPDATA%\Thunderbird`, `%LOCALAPPDATA%\Thunderbird`, `HKCU\Software\Mozilla`)},
	{Name: "Adobe Acrobat Reader", About: "PDF reader starts isolated with no network.", Net: "none",
		Programs: installed(`Adobe\Acrobat DC\Acrobat\Acrobat.exe`),
		Rules:    allow(`%APPDATA%\Adobe`, `%LOCALAPPDATA%\Adobe`, `HKCU\Software\Adobe`)},
	{Name: "VLC media player", About: "Player starts isolated with no network (no streaming).", Net: "none",
		Programs: installed(`VideoLAN\VLC\vlc.exe`), Rules: allow(`%APPDATA%\vlc`)},
	{Name: "7-Zip", About: "Archive tool starts isolated with no network.", Net: "none",
		Programs: installed(`7-Zip\7zFM.exe`), Rules: allow(`HKCU\Software\7-Zip`)},
	{Name: "Notepad++", About: "Editor starts isolated with no network.", Net: "none",
		Programs: installed(`Notepad++\notepad++.exe`), Rules: allow(`%APPDATA%\Notepad++`)},
	{Name: "Microsoft Word", About: "Word starts isolated; it can save only to allowed folders.",
		Programs: installed(`Microsoft Office\root\Office16\WINWORD.EXE`),
		Rules: allow(`%APPDATA%\Microsoft\Office`, `%APPDATA%\Microsoft\Templates`, `%APPDATA%\Microsoft\UProof`,
			`%LOCALAPPDATA%\Microsoft\Office`, `HKCU\Software\Microsoft\Office`)},
}

// Import adds the preset for the program at path. Rules already there are kept.
func (p *Policy) Import(preset Preset, path string) {
	a := &p.Apps[p.AddApp("always", path)]
	a.Mode, a.UI = "always", a.UI || preset.UI
	if preset.Net != "" {
		a.Net = preset.Net
	}
next:
	for _, r := range preset.Rules {
		for _, have := range a.Rules {
			if have == r {
				continue next
			}
		}
		a.Rules = append(a.Rules, r)
	}
}
