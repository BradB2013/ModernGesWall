//go:build windows

// The rule library: ready-made application entries, applied only when imported.
package main

import (
	"os"
	"strings"

	"gsw/internal/policy"
	"gsw/internal/win"
)

var (
	library                             *dialog
	libraryList, libraryInfo, libraryAt uintptr
	libraryRules                        uintptr
)

// findProgram returns where the preset's program is installed, or "".
func findProgram(preset policy.Preset) string {
	for _, p := range preset.Programs {
		full := expand(p)
		if strings.Contains(full, "%") {
			continue
		}
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return full
		}
	}
	return ""
}

func showPreset() {
	i := listSelected(libraryList)
	listClear(libraryRules)
	if i < 0 || i >= len(policy.Library) {
		setText(libraryInfo, "Choose a program to see what its rules would do.")
		setText(libraryAt, "")
		return
	}
	preset := policy.Library[i]
	setText(libraryInfo, preset.About)
	if path := findProgram(preset); path != "" {
		setText(libraryAt, path)
	} else {
		setText(libraryAt, "Not found in Program Files on this computer.")
	}
	listAdd(libraryRules, "Always starts isolated")
	if preset.Net == "none" {
		listAdd(libraryRules, "No network")
	}
	if preset.UI {
		listAdd(libraryRules, "May use the clipboard and other windows")
	}
	for _, r := range preset.Rules {
		listAdd(libraryRules, "Allow  |  "+r.Path)
	}
	sendMessage.Call(libraryRules, 0x194, 900, 0)
}

func importPreset() {
	i := listSelected(libraryList)
	if i < 0 || i >= len(policy.Library) {
		win.Box("Choose a program first.", win.IconInf)
		return
	}
	preset := policy.Library[i]
	path := findProgram(preset)
	if path == "" {
		path = pickFile("Where is "+preset.Name+"?", "Programs (*.exe)", "*.exe")
	}
	if path == "" {
		return
	}
	p := loadPolicy()
	p.Import(preset, path)
	if savePolicy(p) {
		win.Box(preset.Name+" rules imported. You can change or remove them under Policy rules.", win.IconInf)
	}
}

func showLibrary() {
	if library == nil {
		d := newDialog("Rule library", pageWidth, pageHeight)
		d.click = func(id uintptr) {
			switch id {
			case 1:
				showPreset()
			case 2:
				importPreset()
			}
		}
		d.add("STATIC", "Ready-made rules for common programs. Nothing applies until you import it.", 0, 16, 8, 760, 20, 0)
		libraryList = d.add("LISTBOX", "", listStyle|0x1 /* notify */, 16, 36, 230, 440, 1)
		libraryInfo = d.add("STATIC", "", 0, 262, 36, 520, 22, 0)
		libraryAt = d.add("STATIC", "", 0x4000 /* end ellipsis */, 262, 62, 520, 22, 0)
		libraryRules = d.add("LISTBOX", "", listStyle, 262, 92, 520, 384, 0)
		d.add("BUTTON", "Import these rules", 0, 262, 490, 170, 30, 2)
		for _, preset := range policy.Library {
			listAdd(libraryList, preset.Name)
		}
		library = d
	}
	showPreset()
	library.show()
}
