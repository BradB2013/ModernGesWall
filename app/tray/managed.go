//go:build windows

// Group Policy: values under HKLM\SOFTWARE\Policies\GSW, which win over policy.txt.
package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"gsw/internal/policy"
	"gsw/internal/win"
)

const managedKey = `SOFTWARE\Policies\GSW`

var regEnumValue = syscall.NewLazyDLL("advapi32.dll").NewProc("RegEnumValueW")

func openManaged(path string) (syscall.Handle, bool) {
	var key syscall.Handle
	err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, win.U(path), 0, syscall.KEY_READ|0x100 /* 64-bit view */, &key)
	return key, err == nil
}

func managed() policy.Managed {
	var m policy.Managed
	key, ok := openManaged(managedKey)
	if !ok {
		return m
	}
	defer syscall.RegCloseKey(key)
	number := func(name string) *uint32 {
		var kind, value uint32
		size := uint32(4)
		if syscall.RegQueryValueEx(key, win.U(name), nil, &kind, (*byte)(unsafe.Pointer(&value)), &size) != nil ||
			kind != syscall.REG_DWORD {
			return nil
		}
		return &value
	}
	m.Level, m.Net = number("Level"), number("Network")
	m.Redirect, m.TrustMicrosoft = number("Redirect"), number("TrustMicrosoft")
	m.Origins, m.Popups = number("UntrustedOrigins"), number("ShowPopups")
	m.Clipboard, m.Windows = number("BlockClipboard"), number("BlockWindows")
	m.Keys = number("BlockKeyboard")
	if rules, ok := openManaged(managedKey + `\Rules`); ok {
		defer syscall.RegCloseKey(rules)
		for i := uintptr(0); i < 1000; i++ {
			var name [256]uint16
			var data [1024]uint16
			nameLen, size, kind := uint32(len(name)), uint32(len(data)*2-2), uint32(0)
			r, _, _ := regEnumValue.Call(uintptr(rules), i, uintptr(unsafe.Pointer(&name[0])),
				uintptr(unsafe.Pointer(&nameLen)), 0, uintptr(unsafe.Pointer(&kind)),
				uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size)))
			if r == 259 { // no more
				break
			}
			if r == 0 && kind == syscall.REG_SZ {
				m.Rules = append(m.Rules, syscall.UTF16ToString(data[:]))
			}
		}
	}
	return m
}

// effective is the policy in force. Never save it: it includes what Group Policy sets.
func effective() *policy.Policy { return managed().Overlay(loadPolicy()) }

var (
	managedSeen  string
	managedTicks int
)

func managedState() string {
	m := managed()
	value := func(v *uint32) int64 {
		if v == nil {
			return -1
		}
		return int64(*v)
	}
	return fmt.Sprint(value(m.Level), value(m.Net), value(m.Redirect), value(m.TrustMicrosoft), value(m.Origins),
		value(m.Clipboard), value(m.Windows), value(m.Popups), value(m.Keys), m.Rules)
}

// watchManaged loads the policy again when Group Policy changes. Called on each timer tick.
func watchManaged() {
	if managedTicks++; managedTicks%30 != 0 {
		return
	}
	now := managedState()
	if now == managedSeen {
		return
	}
	managedSeen = now
	if protected && ctl("apply", policyPath()) {
		note("Group Policy changed; policy loaded again")
	}
}
