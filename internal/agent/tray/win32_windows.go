package tray

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Die wenigen Aufrufe von Windows, die das Symbol braucht. Ohne cgo und ohne
// weitere Abhängigkeit. Zeiger gehen direkt an SyscallN, damit Go den
// Speicher so lange festhält.

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	gdi32   = windows.NewLazySystemDLL("gdi32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")
	dwmapi  = windows.NewLazySystemDLL("dwmapi.dll")
	uxtheme = windows.NewLazySystemDLL("uxtheme.dll")

	pRegisterClassEx        = user32.NewProc("RegisterClassExW")
	pCreateWindowEx         = user32.NewProc("CreateWindowExW")
	pDefWindowProc          = user32.NewProc("DefWindowProcW")
	pDestroyWindow          = user32.NewProc("DestroyWindow")
	pGetMessage             = user32.NewProc("GetMessageW")
	pTranslateMessage       = user32.NewProc("TranslateMessage")
	pDispatchMessage        = user32.NewProc("DispatchMessageW")
	pIsDialogMessage        = user32.NewProc("IsDialogMessageW")
	pPostMessage            = user32.NewProc("PostMessageW")
	pSendMessage            = user32.NewProc("SendMessageW")
	pPostQuitMessage        = user32.NewProc("PostQuitMessage")
	pRegisterWindowMessage  = user32.NewProc("RegisterWindowMessageW")
	pMessageFilter          = user32.NewProc("ChangeWindowMessageFilterEx")
	pSetTimer               = user32.NewProc("SetTimer")
	pKillTimer              = user32.NewProc("KillTimer")
	pShowWindow             = user32.NewProc("ShowWindow")
	pIsWindowVisible        = user32.NewProc("IsWindowVisible")
	pSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	pSetFocus               = user32.NewProc("SetFocus")
	pGetFocus               = user32.NewProc("GetFocus")
	pSetWindowPos           = user32.NewProc("SetWindowPos")
	pSetWindowText          = user32.NewProc("SetWindowTextW")
	pInvalidateRect         = user32.NewProc("InvalidateRect")
	pFillRect               = user32.NewProc("FillRect")
	pGetWindowRect          = user32.NewProc("GetWindowRect")
	pGetClientRect          = user32.NewProc("GetClientRect")
	pAdjustWindowRect       = user32.NewProc("AdjustWindowRectExForDpi")
	pGetDpiForWindow        = user32.NewProc("GetDpiForWindow")
	pSystemMetricsForDpi    = user32.NewProc("GetSystemMetricsForDpi")
	pSystemParametersForDpi = user32.NewProc("SystemParametersInfoForDpi")
	pSystemParameters       = user32.NewProc("SystemParametersInfoW")
	pSetDpiAwareness        = user32.NewProc("SetProcessDpiAwarenessContext")
	pMonitorFromRect        = user32.NewProc("MonitorFromRect")
	pGetMonitorInfo         = user32.NewProc("GetMonitorInfoW")
	pGetDC                  = user32.NewProc("GetDC")
	pReleaseDC              = user32.NewProc("ReleaseDC")
	pDrawText               = user32.NewProc("DrawTextW")
	pGetSysColor            = user32.NewProc("GetSysColor")
	pCreateIcon             = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon            = user32.NewProc("DestroyIcon")
	pLoadCursor             = user32.NewProc("LoadCursorW")

	pCreateFont   = gdi32.NewProc("CreateFontIndirectW")
	pSelectObject = gdi32.NewProc("SelectObject")
	pDeleteObject = gdi32.NewProc("DeleteObject")
	pCreateBrush  = gdi32.NewProc("CreateSolidBrush")
	pSetTextColor = gdi32.NewProc("SetTextColor")
	pSetBkColor   = gdi32.NewProc("SetBkColor")

	pNotifyIcon     = shell32.NewProc("Shell_NotifyIconW")
	pNotifyIconRect = shell32.NewProc("Shell_NotifyIconGetRect")
	pDwmAttribute   = dwmapi.NewProc("DwmSetWindowAttribute")
	pSetWindowTheme = uxtheme.NewProc("SetWindowTheme")
)

const (
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmSettingChange  = 0x001A
	wmSetFont        = 0x0030
	wmContextMenu    = 0x007B
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138
	wmDpiChanged     = 0x02E0
	wmUser           = 0x0400
	wmApp            = 0x8000

	msgIcon   = wmApp + 1 // Meldung vom Symbol
	msgStatus = wmApp + 2 // neuer Status liegt bereit
	msgEnd    = wmApp + 3 // der Dienst hat die Eingabe geschlossen

	ninSelect    = wmUser     // Klick
	ninKeySelect = wmUser + 1 // Eingabetaste

	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4
	nifMessage    = 0x01
	nifIcon       = 0x02
	nifTip        = 0x04
	nifShowTip    = 0x80
	iconVersion   = 4

	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsVScroll     = 0x00200000
	wsTabStop     = 0x00010000
	wsBorder      = 0x00800000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsExTool      = 0x00000080
	ssNoPrefix    = 0x0080
	ssEditControl = 0x2000
	esMultiline   = 0x0004
	esReadOnly    = 0x0800
	emSetSel      = 0x00B1
	emScrollCaret = 0x00B7

	dtFlags = 0x0010 | 0x0400 | 0x0800 | 0x2000 // WORDBREAK, CALCRECT, NOPREFIX, EDITCONTROL

	swHide        = 0
	swShow        = 5
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	idCancel      = 2

	windowStyle = wsCaption | wsSysMenu
	windowEx    = wsExTool
)

type rectT struct{ left, top, right, bottom int32 }

type msgT struct {
	hwnd           uintptr
	message        uint32
	wparam, lparam uintptr
	time           uint32
	x, y           int32
	private        uint32
}

type wndClass struct {
	size, style            uint32
	proc                   uintptr
	clsExtra, wndExtra     int32
	instance, icon, cursor uintptr
	background             uintptr
	menuName, className    *uint16
	iconSm                 uintptr
}

// notifyIcon ist NOTIFYICONDATAW.
type notifyIcon struct {
	size        uint32
	wnd         uintptr
	id          uint32
	flags       uint32
	callback    uint32
	icon        uintptr
	tip         [128]uint16
	state       uint32
	stateMask   uint32
	info        [256]uint16
	version     uint32
	infoTitle   [64]uint16
	infoFlags   uint32
	guid        windows.GUID
	balloonIcon uintptr
}

type iconIdentifier struct {
	size uint32
	wnd  uintptr
	id   uint32
	guid windows.GUID
}

type logFont struct {
	height, width, escapement, orientation, weight int32
	other                                          [8]byte
	face                                           [32]uint16
}

// nonClientMetrics ist NONCLIENTMETRICSW.
type nonClientMetrics struct {
	size                     uint32
	border, scrollW, scrollH int32
	captionW, captionH       int32
	caption                  logFont
	smCaptionW, smCaptionH   int32
	smCaption                logFont
	menuW, menuH             int32
	menu, status, message    logFont
	padded                   int32
}

type monitorInfo struct {
	size          uint32
	monitor, work rectT
	flags         uint32
}

type highContrast struct {
	size, flags uint32
	scheme      *uint16
}

func u16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("?") // enthielt ein Nullzeichen
	}
	return p
}

func newIcon(state string, n int32) uintptr {
	b := iconPNG(state, int(n))
	if len(b) == 0 {
		return 0
	}
	h, _, _ := syscall.SyscallN(pCreateIcon.Addr(), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 1, 0x00030000, uintptr(n), uintptr(n), 0)
	return h
}

// theme sind die Farben des Fensters als COLORREF.
type theme struct {
	back, text, label uint32
	dark              bool
}

// currentTheme richtet sich nach Windows: hoher Kontrast vor dunklem Modus.
func currentTheme() theme {
	sys := func(i uintptr) uint32 { c, _, _ := syscall.SyscallN(pGetSysColor.Addr(), i); return uint32(c) }
	const colorWindow, colorWindowText = 5, 8
	hc := highContrast{size: uint32(unsafe.Sizeof(highContrast{}))}
	syscall.SyscallN(pSystemParameters.Addr(), 0x0042, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0)
	if hc.flags&1 != 0 {
		return theme{back: sys(colorWindow), text: sys(colorWindowText), label: sys(colorWindowText)}
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if v, _, err := k.GetIntegerValue("AppsUseLightTheme"); err == nil && v == 0 {
			return theme{back: 0x202020, text: 0xF3F3F3, label: 0xB0B0B0, dark: true}
		}
	}
	return theme{back: 0xFFFFFF, text: 0x1B1B1B, label: 0x5C5C5C}
}
