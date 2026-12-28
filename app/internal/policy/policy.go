// Package policy reads and writes policy.txt. ctl/gswctl.c parses the same format.
package policy

import "strings"

type Rule struct{ Verb, Path string }

type App struct {
	Mode, Path, Net string // Mode: always, never, normal. Net: "" means default.
	Rules           []Rule
	UI              bool // may use the clipboard and other programs' windows
}

type Policy struct {
	Level, Net                   string
	Clipboard, Windows, Redirect bool // Clipboard and Windows true = blocked
	TrustMicrosoft               bool
	Origins, Quiet               bool // untrusted downloads and USB; no popups
	Global                       []Rule
	Apps                         []App
	Comments                     []string
}

// Exempt reports whether the entry for this program lifts the clipboard and window locks.
func (p *Policy) Exempt(path string) bool {
	i := p.app(path)
	return i >= 0 && p.Apps[i].UI
}

// RuleVerbs are the resource rule verbs, shared by all programs and by one program.
var RuleVerbs = map[string]bool{"writable": true, "readonly": true, "secret": true, "redirect-path": true,
	"reg-writable": true, "reg-readonly": true, "reg-secret": true}

func split(line string) (string, string) {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t"); i > 0 {
		return line[:i], strings.TrimSpace(line[i:])
	}
	return line, ""
}

func (p *Policy) app(path string) int {
	for i := range p.Apps {
		if strings.EqualFold(p.Apps[i].Path, path) {
			return i
		}
	}
	return -1
}

// AddApp returns the index of the entry for path, creating it if needed.
func (p *Policy) AddApp(mode, path string) int {
	if i := p.app(path); i >= 0 {
		return i
	}
	p.Apps = append(p.Apps, App{Mode: mode, Path: path})
	return len(p.Apps) - 1
}

func Parse(text string) *Policy {
	p := &Policy{Level: "all", Net: "internet", Clipboard: true, Windows: true}
	current := -1
	var legacy []string
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		verb, arg := split(line)
		switch {
		case verb == "":
		case strings.HasPrefix(verb, "#"):
			p.Comments = append(p.Comments, strings.TrimSpace(line))
		case verb == "app":
			mode, path := split(arg)
			current = p.AddApp(mode, path)
			p.Apps[current].Mode = mode
		case verb == "end":
			current = -1
		case verb == "net":
			if current >= 0 {
				p.Apps[current].Net = arg
			} else {
				p.Net = arg
			}
		case verb == "ui":
			if current >= 0 {
				p.Apps[current].UI = arg == "allow"
			}
		case verb == "level":
			p.Level = arg
		case verb == "clipboard":
			p.Clipboard = arg != "allow"
		case verb == "windows":
			p.Windows = arg != "allow"
		case verb == "untrusted-origins":
			p.Origins = arg == "on"
		case verb == "popups":
			p.Quiet = arg == "off"
		case verb == "trust-microsoft":
			p.TrustMicrosoft = arg == "on"
		case verb == "redirect":
			p.Redirect = arg == "on"
		case verb == "isolate":
			legacy = append(legacy, arg)
		case RuleVerbs[verb]:
			if current >= 0 {
				p.Apps[current].Rules = append(p.Apps[current].Rules, Rule{verb, arg})
			} else {
				p.Global = append(p.Global, Rule{verb, arg})
			}
		}
	}
	// older "isolate <program>" lines become application entries
	for _, path := range legacy {
		p.Apps[p.AddApp("always", path)].Mode = "always"
	}
	return p
}

func word(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func (p *Policy) String() string {
	lines := append([]string{}, p.Comments...)
	lines = append(lines, "level "+p.Level, "net "+p.Net,
		"clipboard "+word(p.Clipboard, "block", "allow"), "windows "+word(p.Windows, "block", "allow"),
		"redirect "+word(p.Redirect, "on", "off"),
		"trust-microsoft "+word(p.TrustMicrosoft, "on", "off"),
		"untrusted-origins "+word(p.Origins, "on", "off"), "popups "+word(p.Quiet, "off", "on"))
	for _, r := range p.Global {
		lines = append(lines, r.Verb+" "+r.Path)
	}
	for _, a := range p.Apps {
		lines = append(lines, "app "+a.Mode+" "+a.Path)
		if a.Net != "" {
			lines = append(lines, "net "+a.Net)
		}
		if a.UI {
			lines = append(lines, "ui allow")
		}
		for _, r := range a.Rules {
			lines = append(lines, r.Verb+" "+r.Path)
		}
		lines = append(lines, "end")
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}
