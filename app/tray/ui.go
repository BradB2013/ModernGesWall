//go:build windows

// Clipboard and window isolation for processes the driver isolated on its own.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"gsw/internal/policy"
	"gsw/internal/win"
)

// must match shared/protocol.h and ctl/gswctl.c
const (
	cmdGetIsolated = 4
	maxIsolated    = 512

	uiClipboard = 0x02 | 0x04
	uiWindows   = 0x01 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80
)

type isolatedReply struct {
	Count uint32
	Pids  [maxIsolated]uint32
}

var (
	createJob    = kernel32.NewProc("CreateJobObjectW")
	setJobInfo   = kernel32.NewProc("SetInformationJobObject")
	assignJob    = kernel32.NewProc("AssignProcessToJobObject")
	processInJob = kernel32.NewProc("IsProcessInJob")

	uiJob   uintptr
	handled = map[uint32]bool{}
)

func uiLimits() uint32 {
	p := effective()
	var limits uint32
	if p.Clipboard {
		limits |= uiClipboard
	}
	if p.Windows {
		limits |= uiWindows
	}
	return limits
}

// expand resolves %NAME% the way gswctl does.
func expand(path string) string {
	var buf [1024]uint16
	n, _, _ := kernel32.NewProc("ExpandEnvironmentStringsW").Call(uintptr(unsafe.Pointer(win.U(path))),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) > len(buf) {
		return path
	}
	return syscall.UTF16ToString(buf[:])
}

// leaveAlone reports whether pid is part of a program whose entry says "ui allow":
// its image is in that program's folder. Anything else it launches is restricted.
func leaveAlone(pid uint32, p *policy.Policy) bool {
	image := strings.ToLower(imagePath(pid))
	for _, a := range p.Apps {
		if a.UI && strings.HasPrefix(image, strings.ToLower(filepath.Dir(expand(a.Path)))+`\`) {
			return true
		}
	}
	return false
}

func isolatedPids() []uint32 {
	var port syscall.Handle
	hr, _, _ := connect.Call(uintptr(unsafe.Pointer(win.U(`\GswPort`))), 0, 0, 0, 0, uintptr(unsafe.Pointer(&port)))
	if int32(hr) < 0 {
		return nil
	}
	defer syscall.CloseHandle(port)
	cmd := uint32(cmdGetIsolated)
	reply := new(isolatedReply)
	var got uint32
	hr, _, _ = send.Call(uintptr(port), uintptr(unsafe.Pointer(&cmd)), 4,
		uintptr(unsafe.Pointer(reply)), unsafe.Sizeof(*reply), uintptr(unsafe.Pointer(&got)))
	if int32(hr) < 0 || reply.Count > maxIsolated {
		return nil
	}
	return reply.Pids[:reply.Count]
}

// openJob creates the shared job at startup so its name stays valid for gswctl.
func openJob() {
	uiJob, _, _ = createJob.Call(0, uintptr(unsafe.Pointer(win.U(`Local\GswUiJob`))))
}

func restrict(pid, limits uint32) error {
	// SET_QUOTA | TERMINATE | QUERY_LIMITED_INFORMATION
	h, err := syscall.OpenProcess(0x0100|0x0001|0x1000, false, pid)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var in int32
	processInJob.Call(uintptr(h), uiJob, uintptr(unsafe.Pointer(&in)))
	if in != 0 {
		return nil // started by gswctl, or inherited from its parent
	}
	// Store apps arrive inside a job of their own. Putting one in the shared job would
	// nest it, and Windows would then refuse the limits to everything started later.
	var any int32
	processInJob.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&any)))
	if any == 0 && limitJob(uiJob, uintptr(h), limits) == nil {
		return nil
	}
	own, _, e := createJob.Call(0, 0)
	if own == 0 {
		return e
	}
	defer syscall.CloseHandle(syscall.Handle(own)) // the job lives as long as its processes
	return limitJob(own, uintptr(h), limits)
}

func limitJob(job, process uintptr, limits uint32) error {
	if r, _, e := setJobInfo.Call(job, 4 /* basic UI restrictions */, uintptr(unsafe.Pointer(&limits)), 4); r == 0 {
		return e
	}
	if r, _, e := assignJob.Call(job, process); r == 0 {
		return e
	}
	return nil
}

// restrictNew applies the limits to isolated processes seen for the first time.
func restrictNew() {
	if uiJob == 0 {
		return
	}
	live := map[uint32]bool{}
	var limits uint32
	var p *policy.Policy
	for i, pid := range isolatedPids() {
		if i == 0 {
			limits, p = uiLimits(), effective()
		}
		live[pid] = true
		if handled[pid] || limits == 0 || leaveAlone(pid, p) {
			continue
		}
		if err := restrict(pid, limits); err != nil {
			note(fmt.Sprintf("pid %d: could not restrict clipboard and windows: %v", pid, err))
		}
	}
	handled = live
}

func note(text string) {
	f, err := os.OpenFile(filepath.Join(dir, "history.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\r\n", time.Now().Format("2006-01-02 15:04:05"), text)
}
