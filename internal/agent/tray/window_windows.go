package tray

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Show zeigt das Symbol, bis in endet. Es liest Zeilen mit Status als JSON,
// zeigt sie an und schreibt nirgendwohin: kein Knopf, keine Benachrichtigung,
// kein Weg zurück zum Dienst.
func Show(in io.Reader) error {
	runtime.LockOSThread()
	w := &window{theme: currentTheme()}
	if err := w.open(); err != nil {
		return err
	}
	go w.read(in)
	w.loop()
	return nil
}

const (
	iconID     = 1
	timerIcon  = 1
	maxLine    = 1 << 20
	endWait    = 2 * time.Second
	retryIcon  = 2000 // ms
	widthBasic = 430
	widthMore  = 640
	margin     = 16
	labelWidth = 180
	rowGap     = 6
)

type window struct {
	hwnd, instance uintptr
	taskbar        uint32 // Nachricht TaskbarCreated: Explorer ist neu gestartet
	added          bool

	mu   sync.Mutex
	next *Status // noch nicht angezeigt

	cur       Status
	icons     map[string]uintptr
	iconSize  int32
	theme     theme
	brush     uintptr
	font      uintptr
	bold      uintptr
	dpi       int32
	title     uintptr
	moreTitle uintptr
	logTitle  uintptr
	log       uintptr
	rows      []rowControls
	labels    map[uintptr]bool
}

type rowControls struct {
	label, text uintptr
	row         Row
}

// the ist das eine Fenster des Prozesses; Windows ruft proc ohne Kontext auf.
var the *window

func (w *window) open() error {
	the = w
	w.icons, w.labels = map[string]uintptr{}, map[uintptr]bool{}
	const perMonitorV2 = ^uintptr(3) // -4
	syscall.SyscallN(pSetDpiAwareness.Addr(), perMonitorV2)
	class := u16("WinFleetSymbol")
	cursor, _, _ := syscall.SyscallN(pLoadCursor.Addr(), 0, 32512)
	wc := wndClass{proc: syscall.NewCallback(windowProc), cursor: cursor, className: class}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := syscall.SyscallN(pRegisterClassEx.Addr(), uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("Fensterklasse: %w", err)
	}
	r, _, _ := syscall.SyscallN(pRegisterWindowMessage.Addr(), uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	w.taskbar = uint32(r)
	h, _, err := syscall.SyscallN(pCreateWindowEx.Addr(), windowEx, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(u16("WinFleet"))),
		windowStyle, 0, 0, 100, 100, 0, 0, 0, 0)
	if h == 0 {
		return fmt.Errorf("Fenster: %w", err)
	}
	w.hwnd = h
	// Beim Konto Administrator läuft das Symbol erhöht; die Nachricht des
	// Explorers käme sonst nicht an.
	syscall.SyscallN(pMessageFilter.Addr(), h, uintptr(w.taskbar), 1, 0)
	w.applyTheme()
	w.setDPI()
	return nil
}

func (w *window) read(in io.Reader) {
	s := bufio.NewScanner(in)
	s.Buffer(nil, maxLine)
	for s.Scan() {
		var st Status
		if json.Unmarshal(s.Bytes(), &st) != nil {
			continue
		}
		w.mu.Lock()
		w.next = &st
		w.mu.Unlock()
		syscall.SyscallN(pPostMessage.Addr(), w.hwnd, msgStatus, 0, 0)
	}
	// Der Dienst ist weg oder schaltet das Symbol ab. Hängt die Oberfläche,
	// endet der Prozess trotzdem: Er darf kein Update aufhalten.
	time.AfterFunc(endWait, func() { os.Exit(0) })
	syscall.SyscallN(pPostMessage.Addr(), w.hwnd, msgEnd, 0, 0)
}

func (w *window) loop() {
	var m msgT
	for {
		r, _, _ := syscall.SyscallN(pGetMessage.Addr(), uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		// Tab und Esc im Fenster.
		if d, _, _ := syscall.SyscallN(pIsDialogMessage.Addr(), w.hwnd, uintptr(unsafe.Pointer(&m))); d != 0 {
			continue
		}
		syscall.SyscallN(pTranslateMessage.Addr(), uintptr(unsafe.Pointer(&m)))
		syscall.SyscallN(pDispatchMessage.Addr(), uintptr(unsafe.Pointer(&m)))
	}
}

func windowProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	w := the
	def := func() uintptr {
		r, _, _ := syscall.SyscallN(pDefWindowProc.Addr(), hwnd, msg, wparam, lparam)
		return r
	}
	if w.hwnd == 0 { // noch in CreateWindowEx
		return def()
	}
	switch uint32(msg) {
	case msgStatus:
		w.mu.Lock()
		st := w.next
		w.next = nil
		w.mu.Unlock()
		if st != nil {
			w.show(*st)
		}
	case msgIcon:
		switch uint32(lparam) & 0xFFFF {
		case ninSelect, ninKeySelect, wmContextMenu:
			w.toggle()
		}
	case msgEnd:
		w.removeIcon()
		syscall.SyscallN(pDestroyWindow.Addr(), hwnd)
	case wmTimer:
		if wparam == timerIcon {
			w.putIcon()
		}
	case wmClose:
		w.hide()
	case wmCommand:
		if wparam&0xFFFF == idCancel {
			w.hide()
			return 0
		}
		return def()
	case wmEraseBkgnd:
		var r rectT
		syscall.SyscallN(pGetClientRect.Addr(), hwnd, uintptr(unsafe.Pointer(&r)))
		syscall.SyscallN(pFillRect.Addr(), wparam, uintptr(unsafe.Pointer(&r)), w.brush)
		return 1
	case wmCtlColorStatic, wmCtlColorEdit:
		c := w.theme.text
		if w.labels[lparam] {
			c = w.theme.label
		}
		syscall.SyscallN(pSetTextColor.Addr(), wparam, uintptr(c))
		syscall.SyscallN(pSetBkColor.Addr(), wparam, uintptr(w.theme.back))
		return w.brush
	case wmSettingChange:
		if t := currentTheme(); t != w.theme {
			w.theme = t
			w.applyTheme()
		}
		return def()
	case wmDpiChanged:
		w.setDPI()
		w.layout(true)
	case wmDestroy:
		syscall.SyscallN(pPostQuitMessage.Addr(), 0)
	default:
		if uint32(msg) == w.taskbar {
			w.added = false
			w.putIcon()
			return 0
		}
		return def()
	}
	return 0
}

func (w *window) applyTheme() {
	if w.brush != 0 {
		syscall.SyscallN(pDeleteObject.Addr(), w.brush)
	}
	w.brush, _, _ = syscall.SyscallN(pCreateBrush.Addr(), uintptr(w.theme.back))
	var dark int32
	if w.theme.dark {
		dark = 1
	}
	const immersiveDark = 20
	syscall.SyscallN(pDwmAttribute.Addr(), w.hwnd, immersiveDark, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	w.themeLog()
	syscall.SyscallN(pInvalidateRect.Addr(), w.hwnd, 0, 1)
}

// themeLog gibt den Rollbalken der Logzeilen die passende Farbe.
func (w *window) themeLog() {
	if w.log == 0 {
		return
	}
	name := "Explorer"
	if w.theme.dark {
		name = "DarkMode_Explorer"
	}
	syscall.SyscallN(pSetWindowTheme.Addr(), w.log, uintptr(unsafe.Pointer(u16(name))), 0)
}

func (w *window) px(v int32) int32 { return (v*w.dpi + 48) / 96 }

// setDPI passt Schrift und Icons an die Auflösung des Bildschirms an.
func (w *window) setDPI() {
	d, _, _ := syscall.SyscallN(pGetDpiForWindow.Addr(), w.hwnd)
	if d == 0 {
		d = 96
	}
	w.dpi = int32(d)
	m := nonClientMetrics{}
	m.size = uint32(unsafe.Sizeof(m))
	const getNonClientMetrics = 0x0029
	r, _, _ := syscall.SyscallN(pSystemParametersForDpi.Addr(), getNonClientMetrics, uintptr(m.size), uintptr(unsafe.Pointer(&m)), 0, d)
	f := m.message
	if r == 0 {
		f = logFont{height: -w.px(12), weight: 400}
		copy(f.face[:], syscall.StringToUTF16("Segoe UI"))
	}
	b := f
	b.height, b.weight = b.height*5/4, 600
	old, oldBold := w.font, w.bold
	w.font, _, _ = syscall.SyscallN(pCreateFont.Addr(), uintptr(unsafe.Pointer(&f)))
	w.bold, _, _ = syscall.SyscallN(pCreateFont.Addr(), uintptr(unsafe.Pointer(&b)))
	for _, h := range []uintptr{w.title, w.moreTitle, w.logTitle, w.log} {
		w.setFont(h)
	}
	for _, r := range w.rows {
		w.setFont(r.label)
		w.setFont(r.text)
	}
	for _, h := range []uintptr{old, oldBold} {
		if h != 0 {
			syscall.SyscallN(pDeleteObject.Addr(), h)
		}
	}
	const smallIcon = 49 // SM_CXSMICON
	n, _, _ := syscall.SyscallN(pSystemMetricsForDpi.Addr(), smallIcon, d)
	if size := max(int32(n), 16); size != w.iconSize {
		for _, h := range w.icons {
			defer syscall.SyscallN(pDestroyIcon.Addr(), h)
		}
		w.icons, w.iconSize = map[string]uintptr{}, size
		if w.cur.State != "" {
			w.putIcon()
		}
	}
}

func (w *window) setFont(h uintptr) {
	if h == 0 {
		return
	}
	f := w.font
	if h == w.title || h == w.moreTitle {
		f = w.bold
	}
	syscall.SyscallN(pSendMessage.Addr(), h, wmSetFont, f, 1)
}

// putIcon legt das Symbol an oder ändert es. Kurz nach der Anmeldung ist die
// Taskleiste noch nicht da; dann versucht es der Zeitgeber wieder.
func (w *window) putIcon() {
	st := w.cur.State
	if w.icons[st] == 0 {
		w.icons[st] = newIcon(st, w.iconSize)
	}
	n := notifyIcon{wnd: w.hwnd, id: iconID, flags: nifMessage | nifIcon | nifTip | nifShowTip, callback: msgIcon, icon: w.icons[st]}
	n.size = uint32(unsafe.Sizeof(n))
	tip := syscall.StringToUTF16(strings.ReplaceAll(w.cur.Short, "\x00", ""))
	copy(n.tip[:len(n.tip)-1], tip)
	notify := func(what uintptr) bool {
		r, _, _ := syscall.SyscallN(pNotifyIcon.Addr(), what, uintptr(unsafe.Pointer(&n)))
		return r != 0
	}
	if w.added && !notify(nimModify) {
		w.added = false
	}
	if !w.added {
		if !notify(nimAdd) {
			syscall.SyscallN(pSetTimer.Addr(), w.hwnd, timerIcon, retryIcon, 0)
			return
		}
		w.added = true
		n.version = iconVersion
		notify(nimSetVersion)
	}
	syscall.SyscallN(pKillTimer.Addr(), w.hwnd, timerIcon)
}

func (w *window) removeIcon() {
	n := notifyIcon{wnd: w.hwnd, id: iconID}
	n.size = uint32(unsafe.Sizeof(n))
	syscall.SyscallN(pNotifyIcon.Addr(), nimDelete, uintptr(unsafe.Pointer(&n)))
}

func (w *window) show(st Status) {
	icon := st.State != w.cur.State || st.Short != w.cur.Short || !w.added
	w.cur = st
	if icon {
		w.putIcon()
	}
	if w.visible() {
		w.layout(false)
	}
}

func (w *window) visible() bool {
	r, _, _ := syscall.SyscallN(pIsWindowVisible.Addr(), w.hwnd)
	return r != 0
}

func (w *window) hide() { syscall.SyscallN(pShowWindow.Addr(), w.hwnd, swHide) }

func (w *window) toggle() {
	if w.visible() {
		w.hide()
		return
	}
	w.layout(true)
	syscall.SyscallN(pShowWindow.Addr(), w.hwnd, swShow)
	syscall.SyscallN(pSetForegroundWindow.Addr(), w.hwnd)
	if w.log != 0 {
		syscall.SyscallN(pSetFocus.Addr(), w.log)
	}
}

func (w *window) control(class, text string, style uintptr) uintptr {
	h, _, _ := syscall.SyscallN(pCreateWindowEx.Addr(), 0, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))),
		wsChild|wsVisible|style, 0, 0, 0, 0, w.hwnd, 0, 0, 0)
	return h
}

func (w *window) static(text string) uintptr {
	return w.control("STATIC", text, ssNoPrefix|ssEditControl)
}

func setText(h uintptr, text string) {
	syscall.SyscallN(pSetWindowText.Addr(), h, uintptr(unsafe.Pointer(u16(text))))
}

func destroy(h *uintptr) {
	if *h != 0 {
		syscall.SyscallN(pDestroyWindow.Addr(), *h)
		*h = 0
	}
}

// layout bringt die Steuerelemente auf den Stand von cur und ordnet sie an.
// Es sind gewöhnliche Texte, damit Bildschirmleser sie lesen können. Mit
// place rückt das Fenster an die Taskleiste.
func (w *window) layout(place bool) {
	more := len(w.cur.Details) > 0
	all := append(slices.Clone(w.cur.Rows), w.cur.Details...)
	if len(all) != len(w.rows) || more != (w.moreTitle != 0) {
		w.build(more, all)
	}
	setChanged := func(h uintptr, old *string, text string) {
		if *old != text {
			*old = text
			setText(h, text)
		}
	}
	for i := range w.rows {
		r := &w.rows[i]
		setChanged(r.label, &r.row.Label, all[i].Label)
		setChanged(r.text, &r.row.Text, all[i].Text)
	}
	setText(w.title, w.cur.Title)
	if w.log != 0 {
		// Wer gerade darin liest oder markiert, behält seinen Stand.
		if f, _, _ := syscall.SyscallN(pGetFocus.Addr()); f != w.log || place {
			setText(w.log, strings.Join(w.cur.Log, "\r\n"))
			end := ^uintptr(0)
			syscall.SyscallN(pSendMessage.Addr(), w.log, emSetSel, 0, end)
			syscall.SyscallN(pSendMessage.Addr(), w.log, emSetSel, end, end)
			syscall.SyscallN(pSendMessage.Addr(), w.log, emScrollCaret, 0, 0)
		}
	}

	work := w.workArea()
	width := w.px(widthBasic)
	if more {
		width = w.px(widthMore)
	}
	m, gap, lw := w.px(margin), w.px(rowGap), w.px(labelWidth)
	dc, _, _ := syscall.SyscallN(pGetDC.Addr(), w.hwnd)
	height := func(font uintptr, text string, width int32) int32 {
		if text == "" {
			text = " "
		}
		old, _, _ := syscall.SyscallN(pSelectObject.Addr(), dc, font)
		r := rectT{right: width}
		s := syscall.StringToUTF16(strings.ReplaceAll(text, "\x00", ""))
		syscall.SyscallN(pDrawText.Addr(), dc, uintptr(unsafe.Pointer(&s[0])), ^uintptr(0), uintptr(unsafe.Pointer(&r)), dtFlags)
		syscall.SyscallN(pSelectObject.Addr(), dc, old)
		return r.bottom
	}
	move := func(h uintptr, x, y, cx, cy int32) {
		syscall.SyscallN(pSetWindowPos.Addr(), h, 0, uintptr(x), uintptr(y), uintptr(cx), uintptr(cy), swpNoZOrder|swpNoActivate)
	}
	y := m
	heading := func(h uintptr, font uintptr, text string) {
		cy := height(font, text, width-2*m)
		move(h, m, y, width-2*m, cy)
		y += cy + gap
	}
	heading(w.title, w.bold, w.cur.Title)
	y += gap
	for i, r := range w.rows {
		if more && i == len(w.cur.Rows) {
			y += 2 * gap
			heading(w.moreTitle, w.bold, moreText)
			y += gap
		}
		cy := max(height(w.font, r.row.Label, lw-gap), height(w.font, r.row.Text, width-2*m-lw))
		move(r.label, m, y, lw-gap, cy)
		move(r.text, m+lw, y, width-2*m-lw, cy)
		y += cy + gap
	}
	frame := rectT{}
	syscall.SyscallN(pAdjustWindowRect.Addr(), uintptr(unsafe.Pointer(&frame)), windowStyle, 0, windowEx, uintptr(w.dpi))
	if w.log != 0 {
		heading(w.logTitle, w.font, logText)
		left := work.bottom - work.top - (frame.bottom - frame.top) - y - 2*m
		cy := min(max(left, w.px(60)), w.px(200))
		move(w.log, m, y, width-2*m, cy)
		y += cy + gap
	}
	y += m - gap
	syscall.SyscallN(pReleaseDC.Addr(), w.hwnd, dc)

	cx, cy := width+frame.right-frame.left, y+frame.bottom-frame.top
	x0, y0 := work.right-cx-w.px(8), work.bottom-cy-w.px(8)
	if !place {
		// Der Nutzer kann es verschoben haben: nur rücken, wenn es sonst über
		// den Rand wüchse.
		var r rectT
		syscall.SyscallN(pGetWindowRect.Addr(), w.hwnd, uintptr(unsafe.Pointer(&r)))
		work = monitorWork(r)
		x0, y0 = min(r.left, work.right-cx), min(r.top, work.bottom-cy)
	}
	move(w.hwnd, max(work.left, x0), max(work.top, y0), cx, cy)
	syscall.SyscallN(pInvalidateRect.Addr(), w.hwnd, 0, 1)
}

const (
	moreText = "Technische Einzelheiten"
	logText  = "Letzte Zeilen im Log des Agents"
)

func (w *window) build(more bool, all []Row) {
	for i := range w.rows {
		destroy(&w.rows[i].label)
		destroy(&w.rows[i].text)
	}
	destroy(&w.title)
	destroy(&w.moreTitle)
	destroy(&w.logTitle)
	destroy(&w.log)
	w.rows, w.labels = nil, map[uintptr]bool{}
	// In dieser Reihenfolge liest ein Bildschirmleser.
	w.title = w.static(w.cur.Title)
	w.setFont(w.title)
	for i, r := range all {
		if more && i == len(w.cur.Rows) {
			w.moreTitle = w.static(moreText)
			w.setFont(w.moreTitle)
		}
		c := rowControls{label: w.static(r.Label), text: w.static(r.Text), row: r}
		w.setFont(c.label)
		w.setFont(c.text)
		w.labels[c.label] = true
		w.rows = append(w.rows, c)
	}
	if more {
		w.logTitle = w.static(logText)
		w.labels[w.logTitle] = true
		w.setFont(w.logTitle)
		w.log = w.control("EDIT", "", wsBorder|wsVScroll|wsTabStop|esMultiline|esReadOnly)
		w.setFont(w.log)
		w.themeLog()
	}
}

// workArea ist die freie Fläche des Bildschirms mit dem Symbol.
func (w *window) workArea() rectT {
	id := iconIdentifier{wnd: w.hwnd, id: iconID}
	id.size = uint32(unsafe.Sizeof(id))
	var r rectT
	syscall.SyscallN(pNotifyIconRect.Addr(), uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&r)))
	return monitorWork(r)
}

// monitorWork ist die freie Fläche des Bildschirms, auf dem r liegt.
func monitorWork(r rectT) rectT {
	const nearest = 2
	mon, _, _ := syscall.SyscallN(pMonitorFromRect.Addr(), uintptr(unsafe.Pointer(&r)), nearest)
	info := monitorInfo{}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := syscall.SyscallN(pGetMonitorInfo.Addr(), mon, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return rectT{right: 1024, bottom: 740}
	}
	return info.work
}
