//go:build windows

// Questions and messages in the same style as the blocked-action popup.
package main

import (
	"syscall"
	"time"
	"unsafe"

	"gsw/internal/win"
)

const (
	boxWidth           = 430
	buttonWidth        = 130
	buttonHeight       = 32
	wmKeyDown          = 0x0100
	drawWrap           = 0x10 | 0x800 // word break, '&' shown literally
	drawMeasure        = 0x400
	vkReturn, vkEscape = 0x0D, 0x1B
	vkSpace, vkTab     = 0x20, 0x09
	vkLeft, vkRight    = 0x25, 0x27
)

type question struct {
	wnd      uintptr
	text     string
	labels   []string // one button, or "yes" then "no"
	focus    int
	answer   int // index of the button chosen, -1 while open
	height   int32
	openedAt time.Time
}

var (
	questions     = map[uintptr]*question{}
	questionReady bool
)

func (q *question) buttons() []rect {
	out := make([]rect, len(q.labels))
	right := int32(boxWidth - 12)
	for i := len(q.labels) - 1; i >= 0; i-- {
		out[i] = rect{right - buttonWidth, q.height - buttonHeight - 12, right, q.height - 12}
		right -= buttonWidth + 10
	}
	return out
}

// choose ignores answers in the first moment, so a click or key already on its way
// when the question appears cannot answer it.
func (q *question) choose(i int) {
	if time.Since(q.openedAt) > 400*time.Millisecond {
		q.answer = i
	}
}

func paintQuestion(q *question) {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(q.wnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(q.wnd, uintptr(unsafe.Pointer(&ps)))
	all := rect{0, 0, boxWidth, q.height}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&all)), bodyBrush)
	head := rect{0, 0, boxWidth, headerHeight}
	fillRect.Call(dc, uintptr(unsafe.Pointer(&head)), headerBrush)
	bkMode.Call(dc, 1)
	drawLogo(dc, 10, 8, 18)
	textColor.Call(dc, 0x8B3A1F)
	draw(dc, boldFont, "GSW Policy Notifications", rect{34, 0, boxWidth - 12, headerHeight}, 0)
	textColor.Call(dc, 0x101010)
	body := rect{12, headerHeight + 10, boxWidth - 12, q.height - buttonHeight - 18}
	selectObj.Call(dc, plainFont)
	drawText.Call(dc, uintptr(unsafe.Pointer(win.U(q.text))), ^uintptr(0), uintptr(unsafe.Pointer(&body)), drawWrap)
	for i, r := range q.buttons() {
		edge, face := r, rect{r.Left + 1, r.Top + 1, r.Right - 1, r.Bottom - 1}
		if i == q.focus {
			face = rect{r.Left + 2, r.Top + 2, r.Right - 2, r.Bottom - 2}
		}
		fillRect.Call(dc, uintptr(unsafe.Pointer(&edge)), accentBrush)
		fillRect.Call(dc, uintptr(unsafe.Pointer(&face)), headerBrush)
		draw(dc, boldFont, q.labels[i], r, 0x1 /* centred */)
	}
}

func questionProc(wnd, msg, wparam, lparam uintptr) uintptr {
	q := questions[wnd]
	if q != nil {
		switch msg {
		case 0x000F:
			paintQuestion(q)
			return 0
		case wmClose:
			q.answer = len(q.labels) - 1
			return 0
		case wmClick:
			x, y := int32(int16(lparam)), int32(int16(lparam>>16))
			for i, r := range q.buttons() {
				if x >= r.Left && x < r.Right && y >= r.Top && y < r.Bottom {
					q.choose(i)
				}
			}
			return 0
		case wmKeyDown:
			switch wparam {
			case vkReturn, vkSpace:
				q.choose(q.focus)
			case vkEscape:
				q.choose(len(q.labels) - 1)
			case vkTab, vkLeft, vkRight:
				q.focus = (q.focus + 1) % len(q.labels)
				invalidate.Call(wnd, 0, 1)
			}
			return 0
		}
	}
	r, _, _ := defProc.Call(wnd, msg, wparam, lparam)
	return r
}

// place centres a question over the main window, or puts a launch prompt where the
// notifications appear.
func place(height int32, corner bool) (int32, int32) {
	var work rect
	sysParams.Call(0x30 /* work area */, 0, uintptr(unsafe.Pointer(&work)), 0)
	if corner {
		bottom := work.Bottom - 8
		for _, wnd := range []uintptr{popup, redirectPopup, networkPopup, allowedPopup} { // above whichever notifications are up
			if seen, _, _ := user32.NewProc("IsWindowVisible").Call(wnd); wnd != 0 && seen != 0 {
				var r rect
				windowRect.Call(wnd, uintptr(unsafe.Pointer(&r)))
				bottom = min(bottom, r.Top-8)
			}
		}
		return work.Right - boxWidth - 8, bottom - height
	}
	area := work
	if seen, _, _ := user32.NewProc("IsWindowVisible").Call(mainWnd); mainWnd != 0 && seen != 0 {
		windowRect.Call(mainWnd, uintptr(unsafe.Pointer(&area)))
	}
	return (area.Left + area.Right - boxWidth) / 2, (area.Top + area.Bottom - height) / 2
}

// showQuestion waits for an answer and returns the index of the button chosen.
func showQuestion(text string, labels []string, focus int, corner bool) int {
	createTheme()
	if !questionReady {
		newClass("GswQuestion", syscall.NewCallback(questionProc), 0)
		questionReady = true
	}
	// measure the wrapped text to size the window
	dc, _, _ := user32.NewProc("GetDC").Call(0)
	measured := rect{12, 0, boxWidth - 12, 0}
	selectObj.Call(dc, plainFont)
	drawText.Call(dc, uintptr(unsafe.Pointer(win.U(text))), ^uintptr(0), uintptr(unsafe.Pointer(&measured)),
		drawWrap|drawMeasure)
	user32.NewProc("ReleaseDC").Call(0, dc)
	q := &question{text: text, labels: labels, focus: focus, answer: -1, openedAt: time.Now()}
	q.height = headerHeight + 10 + min(measured.Bottom, 420) + 16 + buttonHeight + 12
	x, y := place(q.height, corner)
	// topmost, no taskbar button, borderless with a thin frame, like the notifications
	q.wnd, _, _ = createWindow.Call(0x8|0x80, uintptr(unsafe.Pointer(win.U("GswQuestion"))),
		uintptr(unsafe.Pointer(win.U("GSW"))), 0x80000000|0x00800000, uintptr(x), uintptr(y),
		boxWidth, uintptr(q.height), 0, 0, 0, 0)
	if q.wnd == 0 { // never lose a question
		return len(labels) - 1
	}
	questions[q.wnd] = q
	modal := !corner && mainWnd != 0
	if modal {
		enableWindow.Call(mainWnd, 0)
	}
	showWindow.Call(q.wnd, 5)
	foreground.Call(q.wnd)
	var m message
	for q.answer < 0 {
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
			postQuit.Call(m.WParam)
			q.answer = len(labels) - 1
			break
		}
		translate.Call(uintptr(unsafe.Pointer(&m)))
		dispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
	if modal {
		enableWindow.Call(mainWnd, 1)
	}
	delete(questions, q.wnd)
	user32.NewProc("DestroyWindow").Call(q.wnd)
	return q.answer
}

// themedBox stands in for the Windows message box everywhere in the tray program.
func themedBox(text string, flags uintptr) int {
	if flags&0xF != win.YesNo {
		showQuestion(text, []string{"OK"}, 0, false)
		return 1
	}
	focus := 0
	if flags&win.DefNo != 0 {
		focus = 1
	}
	if showQuestion(text, []string{"Yes", "No"}, focus, false) == 0 {
		return win.IDYes
	}
	return 7 // no
}

// allowOrDeny is the launch prompt. Deny is selected, so typing cannot allow by accident.
func allowOrDeny(text string) bool {
	return showQuestion(text, []string{"Allow", "Deny"}, 1, true) == 0
}
