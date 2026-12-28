//go:build windows

// The "Trust rules" page (publishers and exact files) and the launch prompt.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gsw/internal/policy"
	"gsw/internal/win"
)

var (
	trust     *dialog
	trustList uintptr
	trustRows []int // index into Publishers, or len(Publishers)+index into Hashes
)

func refreshTrust() {
	listClear(trustList)
	trustRows = nil
	p := loadPolicy()
	describeHash := func(h policy.Hash) string {
		what := "Always isolate this exact file:  "
		if h.Mode == "never" {
			what = "Trusted exact file:  "
		}
		return what + clean(h.Name) + "   (" + h.Sum[:12] + "...)"
	}
	for i, name := range p.Publishers {
		listAdd(trustList, "Trusted publisher:  "+clean(name))
		trustRows = append(trustRows, i)
	}
	for i, h := range p.Hashes {
		listAdd(trustList, describeHash(h))
		trustRows = append(trustRows, len(p.Publishers)+i)
	}
	// what Group Policy adds comes after the user's own and cannot be removed here
	all := effective()
	for _, name := range all.Publishers[len(p.Publishers):] {
		listAdd(trustList, "[Group Policy]  Trusted publisher:  "+clean(name))
	}
	for _, h := range all.Hashes[len(p.Hashes):] {
		listAdd(trustList, "[Group Policy]  "+describeHash(h))
	}
	sendMessage.Call(trustList, 0x194, 1400, 0)
}

func addPublisher() {
	path := pickFile("Choose a program signed by the publisher", "Programs (*.exe)", "*.exe")
	if path == "" {
		return
	}
	c := exec.Command(filepath.Join(dir, "gswctl.exe"), "signer", path)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.Output()
	name := strings.TrimSpace(string(out))
	if err != nil || name == "" {
		win.Box("That file has no valid signature, so there is no publisher to trust.", win.IconWrn)
		return
	}
	if win.Box("Trust downloads signed by this publisher?\n\n"+clean(name)+
		"\n\nNew downloaded programs they sign will run without isolation. Script tools and browsers "+
		"stay isolated.", win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	p := loadPolicy()
	p.AddPublisher(name)
	if savePolicy(p) {
		refreshTrust()
	}
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func addHash(mode string) {
	path := pickFile("Choose the program", "Programs (*.exe)", "*.exe")
	if path == "" {
		return
	}
	sum, size, err := hashFile(path)
	if err != nil || size == 0 || size > 0xFFFFFFFF {
		win.Box("That file could not be read.", win.IconErr)
		return
	}
	question := "Always isolate this exact program, even if it is renamed or moved?"
	if mode == "never" {
		question = "Trust this exact program? It will run without isolation wherever it is."
	}
	if win.Box(question+"\n\n"+clean(path)+"\n\nA changed or updated copy does not match.",
		win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	p := loadPolicy()
	kept := p.Hashes[:0]
	for _, h := range p.Hashes {
		if !strings.EqualFold(h.Sum, sum) {
			kept = append(kept, h)
		}
	}
	p.Hashes = append(kept, policy.Hash{Mode: mode, Sum: sum, Size: size, Name: clean(filepath.Base(path))})
	if savePolicy(p) {
		refreshTrust()
	}
}

func removeTrust() {
	i := listSelected(trustList)
	if i < 0 || i >= len(trustRows) {
		win.Box("Select one of your own entries first. Group Policy entries are set by an administrator.", win.IconInf)
		return
	}
	p := loadPolicy()
	if n := trustRows[i]; n < len(p.Publishers) {
		p.Publishers = append(p.Publishers[:n], p.Publishers[n+1:]...)
	} else if n -= len(p.Publishers); n < len(p.Hashes) {
		p.Hashes = append(p.Hashes[:n], p.Hashes[n+1:]...)
	}
	if savePolicy(p) {
		refreshTrust()
	}
}

func showTrust() {
	if trust == nil {
		d := newDialog("Trust rules", pageWidth, pageHeight)
		d.click = func(id uintptr) {
			switch id {
			case 1:
				addPublisher()
			case 2:
				addHash("never")
			case 3:
				addHash("always")
			case 4:
				removeTrust()
			}
		}
		d.add("STATIC", "Recognize programs by who signed them or by their exact contents.", 0, 16, 8, 700, 20, 0)
		trustList = d.add("LISTBOX", "", listStyle, 16, 34, 768, 404, 0)
		d.add("STATIC", "Removing a publisher does not re-isolate files already verified. Mark those untrusted "+
			"under Untrusted files.", 0, 16, 446, 768, 40, 0)
		d.add("BUTTON", "Trust a publisher...", 0, 16, 500, 170, 30, 1)
		d.add("BUTTON", "Trust an exact file...", 0, 196, 500, 170, 30, 2)
		d.add("BUTTON", "Isolate an exact file...", 0, 376, 500, 180, 30, 3)
		d.add("BUTTON", "Remove", 0, 674, 500, 110, 30, 4)
		trust = d
	}
	refreshTrust()
	trust.show()
}

// ---- launch prompt ----

var (
	asking bool
	asked  = map[string]time.Time{}
)

// askToRun offers to start programs that were stopped because they must run isolated.
func askToRun(fresh []alert) {
	if asking {
		return
	}
	asking = true
	defer func() { asking = false }()
	for _, a := range fresh {
		path := a.target
		key := strings.ToLower(path)
		if a.kind != "(Process)" || len(path) < 4 || path[1] != ':' || !strings.EqualFold(filepath.Ext(path), ".exe") ||
			time.Since(asked[key]) < time.Minute {
			continue
		}
		offerRun(path)
		asked[key] = time.Now() // counted from the answer
	}
}
