//go:build windows

// gsw-setup: installs (or with /uninstall removes) the test-signed driver and tray app.
package main

import (
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"gsw/internal/win"
)

//go:embed payload
var payload embed.FS

var ntQuery = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

const (
	overlayID    = "{6B0D5C3E-2F4A-4E8B-9A17-5D2C8E714A90}"
	overlayClass = `HKLM\SOFTWARE\Classes\CLSID\` + overlayID
	// Windows loads only the first few overlays by name; the leading spaces sort it early
	overlayKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers\  GswUntrusted`
)

func testSigning() bool {
	info := struct{ Length, Options uint32 }{Length: 8}
	var n uint32
	r, _, _ := ntQuery.Call(103 /* code integrity */, uintptr(unsafe.Pointer(&info)), 8, uintptr(unsafe.Pointer(&n)))
	return r == 0 && info.Options&0x02 != 0
}

func run(name string, args ...string) error {
	c := exec.Command(win.System32(name), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v\n%s", name, args, err, out)
	}
	return nil
}

// built from the system drive, not an environment variable a user could redirect
func installDir() string {
	root := os.Getenv("SystemRoot")
	if len(root) < 2 {
		root = `C:\Windows`
	}
	return root[:2] + `\Program Files\GSW`
}

func install() error {
	if !testSigning() {
		if win.Box("Windows test-signing mode is off, so this driver cannot load.\n\n"+
			"Turn it on now? This lowers Windows security. Only do it in a test virtual machine.",
			win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
			return nil
		}
		if err := run("bcdedit.exe", "/set", "testsigning", "on"); err != nil {
			return fmt.Errorf("turn Secure Boot off in the VM settings, then try again\n%w", err)
		}
		win.Box("Restart the VM, then run this setup again.", win.IconInf)
		return nil
	}

	dir := installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"gsw.sys", "gswctl.exe", "gsw-tray.exe", "gswovl.dll", "policy.txt"} {
		data, err := payload.ReadFile("payload/" + name)
		if err != nil {
			return err
		}
		target := filepath.Join(dir, name)
		if name == "gsw.sys" {
			target = win.System32(`drivers\gsw.sys`)
		}
		if name == "policy.txt" {
			if _, err := os.Stat(target); err == nil {
				continue // keep the user's rules
			}
		}
		if err := os.WriteFile(target, data, 0o755); err != nil {
			return fmt.Errorf("writing %s (run /uninstall and restart first if upgrading): %w", target, err)
		}
	}
	// Explorer icon overlay on untrusted files (the CLSID matches shellext/overlay.c)
	for _, a := range [][]string{
		{overlayClass, "/ve", "/d", "GSW untrusted file overlay"},
		{overlayClass + `\InprocServer32`, "/ve", "/d", filepath.Join(dir, "gswovl.dll")},
		{overlayClass + `\InprocServer32`, "/v", "ThreadingModel", "/d", "Apartment"},
		{overlayKey, "/ve", "/d", overlayID},
	} {
		if err := run("reg.exe", append(append([]string{"add"}, a...), "/f")...); err != nil {
			return err
		}
	}

	// Group Policy templates, so the settings show up in gpedit.msc
	defs := filepath.Join(filepath.Dir(win.System32("")), "PolicyDefinitions")
	for name, target := range map[string]string{"gsw.admx": "gsw.admx", "gsw.adml": `en-US\gsw.adml`} {
		data, err := payload.ReadFile("payload/" + name)
		if err != nil {
			return err
		}
		path := filepath.Join(defs, target)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
	}
	self, _ := os.Executable()
	if data, err := os.ReadFile(self); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "gsw-setup.exe"), data, 0o755)
	}

	if run("sc.exe", "query", "gsw") != nil {
		if err := run("sc.exe", "create", "gsw", "type=", "filesys", "start=", "demand", "binPath=",
			`System32\drivers\gsw.sys`, "depend=", "FltMgr", "group=", "FSFilter Activity Monitor"); err != nil {
			return err
		}
	}
	base := `HKLM\SYSTEM\CurrentControlSet\Services\gsw\Instances`
	for _, a := range [][]string{
		{base, "DefaultInstance", "REG_SZ", "gsw Instance"},
		{base + `\gsw Instance`, "Altitude", "REG_SZ", "370099"},
		{base + `\gsw Instance`, "Flags", "REG_DWORD", "0"},
	} {
		if err := run("reg.exe", "add", a[0], "/v", a[1], "/t", a[2], "/d", a[3], "/f"); err != nil {
			return err
		}
	}
	tray := filepath.Join(dir, "gsw-tray.exe")
	if err := run("schtasks.exe", "/create", "/tn", "GSW Tray", "/sc", "onlogon", "/rl", "highest",
		"/tr", `"`+tray+`"`, "/f"); err != nil {
		return err
	}
	for _, class := range []string{"exefile", "lnkfile"} {
		key := `HKLM\SOFTWARE\Classes\` + class + `\shell\GswRun`
		if err := run("reg.exe", "add", key, "/ve", "/d", "Run isolated", "/f"); err != nil {
			return err
		}
		if err := run("reg.exe", "add", key+`\command`, "/ve", "/d", `"`+tray+`" /run "%1"`, "/f"); err != nil {
			return err
		}
	}
	for verb, label := range map[string]string{"untrust": "Mark as untrusted (GSW)", "trust": "Mark as trusted (GSW)"} {
		key := `HKLM\SOFTWARE\Classes\*\shell\Gsw` + verb
		if err := run("reg.exe", "add", key, "/ve", "/d", label, "/f"); err != nil {
			return err
		}
		if err := run("reg.exe", "add", key+`\command`, "/ve", "/d", `"`+tray+`" /`+verb+` "%1"`, "/f"); err != nil {
			return err
		}
	}
	if err := exec.Command(tray).Start(); err != nil {
		return err
	}
	win.Box("Installed. Take a VM snapshot now.\n\nThen right-click the ModernGesWall icon (a blue shield) near the clock and choose "+
		"Start protection. Rules are in "+dir+`\policy.txt.`, win.IconInf)
	return nil
}

func uninstall() {
	_ = run("reg.exe", "delete", overlayKey, "/f")
	_ = run("reg.exe", "delete", overlayClass, "/f")
	for _, class := range []string{"exefile", "lnkfile"} {
		_ = run("reg.exe", "delete", `HKLM\SOFTWARE\Classes\`+class+`\shell\GswRun`, "/f")
	}
	for _, verb := range []string{"untrust", "trust"} {
		_ = run("reg.exe", "delete", `HKLM\SOFTWARE\Classes\*\shell\Gsw`+verb, "/f")
	}
	_ = run("fltmc.exe", "unload", "gsw")
	_ = run("sc.exe", "delete", "gsw")
	// low integrity marks folders; put them back while gswctl is still there
	restored := ""
	if err := run(filepath.Join(installDir(), "gswctl.exe"), "restore-folders"); err != nil {
		restored = "\n\nFolders marked for low integrity could not be restored: " + err.Error()
	}
	_ = run("schtasks.exe", "/delete", "/tn", "GSW Tray", "/f")
	_ = run("taskkill.exe", "/f", "/im", "gsw-tray.exe")
	_ = os.Remove(win.System32(`drivers\gsw.sys`))
	defs := filepath.Join(filepath.Dir(win.System32("")), "PolicyDefinitions")
	_ = os.Remove(filepath.Join(defs, "gsw.admx"))
	_ = os.Remove(filepath.Join(defs, `en-US\gsw.adml`))
	win.Box("Removed. Restart the VM. You can delete "+installDir()+
		" afterwards.\nTo turn test signing off: bcdedit /set testsigning off"+restored, win.IconInf)
}

func main() {
	if !win.Elevate() {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "/uninstall" {
		uninstall()
		return
	}
	if win.Box("This installs an experimental kernel driver that has had little testing. It can crash "+
		"Windows or stop it booting.\n\nUse a virtual machine with a snapshot. Continue?",
		win.YesNo|win.IconWrn|win.DefNo) != win.IDYes {
		return
	}
	if err := install(); err != nil {
		win.Box("Setup failed:\n"+err.Error(), win.IconErr)
	}
}
