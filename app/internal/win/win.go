//go:build windows

// Package win holds the few Win32 helpers shared by the tray and setup programs.
package win

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	user32      = syscall.NewLazyDLL("user32.dll")
	shell32     = syscall.NewLazyDLL("shell32.dll")
	messageBox  = user32.NewProc("MessageBoxW")
	shellExec   = shell32.NewProc("ShellExecuteW")
	isUserAdmin = shell32.NewProc("IsUserAnAdmin")
)

const (
	OK      = 0x0
	YesNo   = 0x4
	IconErr = 0x10
	IconAsk = 0x20
	IconWrn = 0x30
	IconInf = 0x40
	DefNo   = 0x100
	IDYes   = 6
)

func U(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

// Themed, when set, shows messages in the program's own style.
var Themed func(text string, flags uintptr) int

func Box(text string, flags uintptr) int {
	if Themed != nil {
		return Themed(text, flags)
	}
	r, _, _ := messageBox.Call(0, uintptr(unsafe.Pointer(U(text))), uintptr(unsafe.Pointer(U("GSW"))), flags)
	return int(r)
}

// Elevate restarts the program as administrator if needed and reports whether to continue.
func Elevate() bool {
	if r, _, _ := isUserAdmin.Call(); r != 0 {
		return true
	}
	exe, _ := os.Executable()
	args := make([]string, 0, len(os.Args))
	for _, a := range os.Args[1:] {
		args = append(args, syscall.EscapeArg(a))
	}
	shellExec.Call(0, uintptr(unsafe.Pointer(U("runas"))), uintptr(unsafe.Pointer(U(exe))),
		uintptr(unsafe.Pointer(U(strings.Join(args, " ")))), 0, 1)
	return false
}

// System32 returns the full path of a system tool so PATH cannot redirect it.
func System32(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\` + name
}
