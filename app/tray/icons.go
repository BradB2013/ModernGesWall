//go:build windows

// The logo. CI compiles the icons into the program as resources 1 (on) and 2 (off).
package main

var (
	loadImage    = user32.NewProc("LoadImageW")
	moduleHandle = kernel32.NewProc("GetModuleHandleW")
	drawIcon     = user32.NewProc("DrawIconEx")

	logos = map[[2]uintptr]uintptr{}
)

func logo(id, size uintptr) uintptr {
	key := [2]uintptr{id, size}
	if icon := logos[key]; icon != 0 {
		return icon
	}
	module, _, _ := moduleHandle.Call(0)
	icon, _, _ := loadImage.Call(module, id, 1 /* icon */, size, size, 0)
	if icon == 0 { // built without resources
		icon, _, _ = loadIcon.Call(0, 32518 /* IDI_SHIELD */)
	}
	logos[key] = icon
	return icon
}

func drawLogo(dc uintptr, x, y int32, size uintptr) {
	drawIcon.Call(dc, uintptr(x), uintptr(y), logo(1, size), size, size, 0, 0, 3 /* normal */)
}

func trayIcon(on bool) uintptr {
	size, _, _ := user32.NewProc("GetSystemMetrics").Call(49 /* small icon width */)
	if on {
		return logo(1, size)
	}
	return logo(2, size)
}
