// Package policy reads and writes policy.txt. ctl/gswctl.c parses the same format.
package policy

import (
	"strconv"
	"strings"
)

type Rule struct{ Verb, Path string }

type App struct {
	Mode, Path, Net string // Mode: always, never, normal. Net: "" means default.
	Rules           []Rule
	UI              bool // may use the clipboard and other programs' windows
}

// Hash is a rule about one exact file, whatever its name or folder.
type Hash struct {
	Mode, Sum string // Mode: always (isolate) or never
	Size      int64
	Name      string // for people only
}

type Policy struct {
	Level, Net                   string
	Clipboard, Windows, Redirect bool // Clipboard and Windows true = blocked
	TrustMicrosoft               bool
	Origins, Quiet               bool // untrusted downloads and USB; no popups
	Global                       []Rule
	Apps                         []App
	NoAsk                        bool // do not ask to start stopped programs isolated
	KeysAllowed                  bool // isolated programs may watch the keyboard
	LowIntegrity, IsolateOnOpen  bool
	NoCopyMarks                  bool // copies of untrusted files are not marked
	BlockLibraries               bool // trusted programs may not load untrusted libraries
	Publishers                   []string
	Hashes                       []Hash
	Comments                     []string
}

// Exempt reports whether the entry for this program lifts the clipboard and window locks.
func (p *Policy) Exempt(path string) bool {
	i := p.app(path)
	return i >= 0 && p.Apps[i].UI
}

// RuleVerbs are the resource rule verbs, shared by all programs and by one program.
var RuleVerbs = map[string]bool{"writable": true, "readonly": true, "secret": true, "redirect-path": true,
	"reg-writable": true, "reg-readonly": true, "reg-secret": true, "pipe-secret": true}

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
		case verb == "keyboard":
			p.KeysAllowed = arg == "allow"
		case verb == "ask":
			p.NoAsk = arg == "off"
		case verb == "trust-publisher" && arg != "":
			p.AddPublisher(arg)
		case verb == "hash":
			if h, ok := parseHash(arg); ok {
				p.Hashes = append(p.Hashes, h)
			}
		case verb == "trust-microsoft":
			p.TrustMicrosoft = arg == "on"
		case verb == "low-integrity":
			p.LowIntegrity = arg == "on"
		case verb == "isolate-on-open":
			p.IsolateOnOpen = arg == "on"
		case verb == "copy-marks":
			p.NoCopyMarks = arg == "off"
		case verb == "block-untrusted-libraries":
			p.BlockLibraries = arg == "on"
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

func parseHash(arg string) (Hash, bool) {
	mode, rest := split(arg)
	sum, rest := split(rest)
	number, name := split(rest)
	size, err := strconv.ParseInt(number, 10, 64)
	if (mode != "always" && mode != "never") || len(sum) != 64 || strings.Trim(sum, "0123456789abcdefABCDEF") != "" ||
		err != nil || size <= 0 || size > 0xFFFFFFFF {
		return Hash{}, false
	}
	return Hash{mode, sum, size, name}, true
}

// Line is how the rule is written in policy.txt.
func (h Hash) Line() string {
	name := strings.NewReplacer("\r", "", "\n", "").Replace(h.Name)
	return "hash " + h.Mode + " " + h.Sum + " " + strconv.FormatInt(h.Size, 10) + " " + name
}

// AddPublisher adds a trusted signer name once.
func (p *Policy) AddPublisher(name string) {
	name = strings.TrimSpace(name)
	for _, have := range p.Publishers {
		if have == name {
			return
		}
	}
	if name != "" && !strings.ContainsAny(name, "\r\n") {
		p.Publishers = append(p.Publishers, name)
	}
}

// Managed holds what Group Policy sets. A nil setting is left to the user.
type Managed struct {
	Level, Net, Redirect, TrustMicrosoft, Origins, Clipboard, Windows, Popups, Keys *uint32
	Rules                                                                           []string
}

// Overlay returns the policy in force: p with Group Policy applied on top.
func (m Managed) Overlay(p *Policy) *Policy {
	out := Parse(p.String())
	levels, nets := []string{"manual", "listed", "all"}, []string{"all", "internet", "none"}
	if m.Level != nil && *m.Level < 3 {
		out.Level = levels[*m.Level]
	}
	if m.Net != nil && *m.Net < 3 {
		out.Net = nets[*m.Net]
	}
	set := func(to *bool, v *uint32, when bool) {
		if v != nil {
			*to = (*v != 0) == when
		}
	}
	set(&out.Redirect, m.Redirect, true)
	set(&out.TrustMicrosoft, m.TrustMicrosoft, true)
	set(&out.Origins, m.Origins, true)
	set(&out.Clipboard, m.Clipboard, true)
	set(&out.Windows, m.Windows, true)
	set(&out.Quiet, m.Popups, false)
	set(&out.KeysAllowed, m.Keys, false)
	// only single rules; settings and application blocks are not taken from the list
	for _, line := range m.Rules {
		switch verb, arg := split(line); {
		case verb == "trust-publisher":
			out.AddPublisher(arg)
		case verb == "hash":
			if h, ok := parseHash(arg); ok {
				out.Hashes = append(out.Hashes, h)
			}
		case RuleVerbs[verb]:
			out.Global = append(out.Global, Rule{verb, arg})
		}
	}
	return out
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
		"untrusted-origins "+word(p.Origins, "on", "off"), "popups "+word(p.Quiet, "off", "on"), "ask "+word(p.NoAsk, "off", "on"),
		"keyboard "+word(p.KeysAllowed, "allow", "block"),
		"low-integrity "+word(p.LowIntegrity, "on", "off"),
		"isolate-on-open "+word(p.IsolateOnOpen, "on", "off"),
		"copy-marks "+word(p.NoCopyMarks, "off", "on"),
		"block-untrusted-libraries "+word(p.BlockLibraries, "on", "off"))
	for _, name := range p.Publishers {
		lines = append(lines, "trust-publisher "+name)
	}
	for _, h := range p.Hashes {
		lines = append(lines, h.Line())
	}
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
