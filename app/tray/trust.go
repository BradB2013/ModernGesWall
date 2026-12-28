//go:build windows

// When the policy trusts Microsoft or other publishers, verify new downloads and mark those
// really signed by them. The driver still isolates script tools and browsers.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func watchDownloads() {
	seen := map[string]time.Time{} // files already checked, by modification time
	trusting := ""
	for {
		time.Sleep(2 * time.Second)
		p := effective()
		if !p.TrustMicrosoft && len(p.Publishers) == 0 {
			continue
		}
		// a changed list of who is trusted means looking at every file again
		if now := fmt.Sprint(p.TrustMicrosoft, p.Publishers); now != trusting {
			trusting, seen = now, map[string]time.Time{}
		}
		folders := append([]string{filepath.Join(os.Getenv("USERPROFILE"), "Downloads")}, writableFolders()...)
		count := 0
		for _, folder := range folders {
			filepath.WalkDir(folder, func(path string, e fs.DirEntry, err error) error {
				if count > 20000 {
					return fs.SkipAll
				}
				count++
				if err != nil || !e.Type().IsRegular() || !strings.EqualFold(filepath.Ext(path), ".exe") {
					return nil // links are never followed
				}
				info, err := e.Info()
				if err != nil || seen[path].Equal(info.ModTime()) {
					return nil
				}
				if v := labelValue(path); v != 1 && !(v == 0 && p.Origins && fromInternet(path)) {
					return nil
				}
				c := exec.Command(filepath.Join(dir, "gswctl.exe"), "trust-signed", path)
				c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
				err = c.Run()
				if err == nil {
					note(fmt.Sprintf("signature verified, trusted: %q", path))
				}
				// remember the answer; try again later if the file was still being written
				if exit, ok := err.(*exec.ExitError); err == nil || ok && exit.ExitCode() == 2 {
					seen[path] = info.ModTime()
				}
				return nil
			})
		}
	}
}

func fromInternet(path string) bool {
	data, err := os.ReadFile(path + ":Zone.Identifier")
	return err == nil && (strings.Contains(string(data), "ZoneId=3") || strings.Contains(string(data), "ZoneId=4"))
}
