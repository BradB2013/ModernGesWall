//go:build windows

// "Run isolated..." and ending isolated programs.
package main

import (
	"fmt"
	"gsw/internal/policy"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"gsw/internal/win"
)

var (
	openFileName = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW")
	terminate    = kernel32.NewProc("TerminateProcess")
	browsing     bool
)

// layout of OPENFILENAMEW
type openFile struct {
	Size                       uint32
	Owner, Instance            uintptr
	Filter, CustomFilter       *uint16
	MaxCustFilter, FilterIndex uint32
	File                       *uint16
	MaxFile                    uint32
	FileTitle                  *uint16
	MaxFileTitle               uint32
	InitialDir, Title          *uint16
	Flags                      uint32
	FileOffset, FileExtension  uint16
	DefExt                     *uint16
	CustData, Hook             uintptr
	TemplateName               *uint16
	Reserved                   uintptr
	DwReserved, FlagsEx        uint32
}

func runIsolated() {
	if browsing {
		return
	}
	browsing = true
	defer func() { browsing = false }()

	// pairs of label and pattern, each NUL terminated, with a final extra NUL
	var filter []uint16
	for _, s := range []string{"Programs (*.exe)", "*.exe"} {
		u, _ := syscall.UTF16FromString(s)
		filter = append(filter, u...)
	}
	filter = append(filter, 0)
	var file [1024]uint16
	o := openFile{
		Filter: &filter[0], File: &file[0], MaxFile: uint32(len(file)),
		Title: win.U("Choose a program to run isolated"),
		// explorer style, must exist, no read-only box, keep our directory
		Flags: 0x80000 | 0x1000 | 0x4 | 0x8,
	}
	o.Size = uint32(unsafe.Sizeof(o))
	if r, _, _ := openFileName.Call(uintptr(unsafe.Pointer(&o))); r != 0 {
		runTarget(syscall.UTF16ToString(file[:]))
	}
}

// endProcess kills pid only if the driver still lists it as isolated.
func endProcess(pid uint32) error {
	h, err := syscall.OpenProcess(0x1 /* terminate */, false, pid)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	// checked while holding the handle, so the PID cannot be reused in between
	for _, p := range isolatedPids() {
		if p == pid {
			if r, _, e := terminate.Call(uintptr(h), 1); r == 0 {
				return e
			}
			note(fmt.Sprintf("ended isolated pid %d", pid))
			return nil
		}
	}
	return fmt.Errorf("pid %d is no longer isolated", pid)
}

func endSelected() {
	i, _, _ := sendMessage.Call(listBox, 0x188 /* current selection */, 0, 0)
	if int(i) < 0 || int(i) >= len(rowPids) || rowPids[i] == 0 {
		win.Box("Select a program in the list first.", win.IconInf)
		return
	}
	pid := rowPids[i] // copy: the list can refresh while the question is open
	name := clean(filepath.Base(imagePath(pid)))
	q := fmt.Sprintf("End %s (PID %d)? Unsaved work will be lost.", name, pid)
	if win.Box(q, win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	if err := endProcess(pid); err != nil {
		win.Box("Could not end it: "+err.Error(), win.IconErr)
	}
	refreshList()
}

func endAll() {
	if win.Box("End ALL isolated programs? Unsaved work will be lost.", win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	failed := 0
	// a second pass catches programs started during the first
	for pass := 0; pass < 2; pass++ {
		failed = 0
		for _, pid := range isolatedPids() {
			if imagePath(pid) != "" && endProcess(pid) != nil {
				failed++
			}
		}
	}
	if failed > 0 {
		win.Box(fmt.Sprintf("%d program(s) could not be ended.", failed), win.IconWrn)
	}
	refreshList()
}

// edgePath is where Edge is installed, or "".
func edgePath() string {
	for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		path := filepath.Join(os.Getenv(v), `Microsoft\Edge\Application\msedge.exe`)
		if _, err := os.Stat(path); err == nil && filepath.IsAbs(path) {
			return path
		}
	}
	return ""
}

// isolatedEdge starts Edge isolated with its own profile, so it runs beside the normal
// one and cannot touch its settings.
func isolatedEdge() {
	const folder = `%LOCALAPPDATA%\GswEdge`
	path, profile := edgePath(), filepath.Join(os.Getenv("LOCALAPPDATA"), "GswEdge")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		win.Box(err.Error(), win.IconErr)
		return
	}
	p := loadPolicy()
	before := p.String()
	app := &p.Apps[p.AddApp("normal", path)]
	app.UI = true // the locks stop Edge's own sandbox from working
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
	ctl("run", path, "--user-data-dir="+profile, "--no-first-run")
}
