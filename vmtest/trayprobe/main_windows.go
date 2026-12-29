// Command trayprobe liest auf der Test-VM das Fenster des Symbols im
// Infobereich (A3, Test-A3.ps1), in der Sitzung, in der es läuft. Es klickt
// wie ein Nutzer auf das Symbol und liest die Texte, wie ein Bildschirmleser
// sie fände. Nur für die VM-Probe.
//
//	trayprobe read  -out <datei.json> [-png <datei.png>] [-try <ordner>]…
//	trayprobe watch -out <datei.json> -seconds 300 [-until <regex>]…
//
// -try versucht, in dem Ordner eine Datei anzulegen und ihn zu lesen.
// watch schreibt jeden neuen Stand mit und endet, wenn jedes -until einmal
// gepasst hat oder die Zeit um ist.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	gdi32        = windows.NewLazySystemDLL("gdi32.dll")
	findWindowEx = user32.NewProc("FindWindowExW")
	postMessage  = user32.NewProc("PostMessageW")
	sendTimeout  = user32.NewProc("SendMessageTimeoutW")
	isVisible    = user32.NewProc("IsWindowVisible")
	getWindow    = user32.NewProc("GetWindow")
	windowRect   = user32.NewProc("GetWindowRect")
	printWindow  = user32.NewProc("PrintWindow")
	getDC        = user32.NewProc("GetDC")
	dpiAware     = user32.NewProc("SetProcessDpiAwarenessContext")
	iconRect     = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconGetRect")
	createDC     = gdi32.NewProc("CreateCompatibleDC")
	createBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	selectObject = gdi32.NewProc("SelectObject")
	getDIBits    = gdi32.NewProc("GetDIBits")
)

type access struct {
	Dir      string `json:"dir"`
	Readable bool   `json:"readable"`
	Writable bool   `json:"writable"`
}

type report struct {
	At        time.Time         `json:"at"`
	Me        string            `json:"me"`
	Session   uint32            `json:"session"`
	Windows   int               `json:"windows"` // Symbole in dieser Sitzung, erwartet 1
	PID       uint32            `json:"pid"`
	Exe       string            `json:"exe"`
	User      string            `json:"user"`
	Integrity string            `json:"integrity"` // S-1-16-8192: normaler Nutzer
	Icon      bool              `json:"icon"`      // liegt im Infobereich
	Open      bool              `json:"open_before"`
	Title     string            `json:"title"`
	Rows      map[string]string `json:"rows"`
	Details   bool              `json:"details"`
	Log       string            `json:"log"`
	Access    []access          `json:"access"`
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ", ") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "FEHLER:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("Aufruf: trayprobe read|watch …")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	out := fs.String("out", "", "Ergebnis als JSON")
	shot := fs.String("png", "", "Bild des Fensters")
	seconds := fs.Int("seconds", 300, "Höchstdauer von watch")
	var try, until list
	fs.Var(&try, "try", "Ordner, in den geschrieben werden soll")
	fs.Var(&until, "until", "regulärer Ausdruck, der einmal passen muss")
	fs.Parse(args[1:])
	if *out == "" {
		return errors.New("-out fehlt")
	}
	dpiAware.Call(^uintptr(3))
	var v any
	switch args[0] {
	case "read":
		r := look()
		if r.Windows > 0 {
			h := find(0)
			r.Open = visible(h)
			if !r.Open {
				click(h)
			}
			texts(h, &r)
			if *shot != "" {
				if err := picture(h, *shot); err != nil {
					fmt.Fprintln(os.Stderr, "Bild:", err)
				}
			}
			if visible(h) {
				click(h)
			}
		}
		for _, d := range try {
			r.Access = append(r.Access, attempt(d))
		}
		v = r
	case "watch":
		w, err := watch(until, time.Duration(*seconds)*time.Second)
		if err != nil {
			return err
		}
		v = w
	default:
		return errors.New("unbekannter Befehl")
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*out, b, 0o644)
}

func find(after uintptr) uintptr {
	c, _ := syscall.UTF16PtrFromString("WinFleetSymbol")
	h, _, _ := findWindowEx.Call(0, after, uintptr(unsafe.Pointer(c)), 0)
	return h
}

func visible(h uintptr) bool { r, _, _ := isVisible.Call(h); return r != 0 }

// click ist, was die Taskleiste bei einem Klick schickt (NIN_SELECT).
func click(h uintptr) {
	postMessage.Call(h, 0x8001, 0, 0x0400)
	time.Sleep(700 * time.Millisecond)
}

func look() report {
	r := report{At: time.Now(), Rows: map[string]string{}}
	r.Me, _ = owner(windows.CurrentProcess())
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &r.Session)
	for h := find(0); h != 0; h = find(h) {
		r.Windows++
		if r.Windows > 1 {
			continue
		}
		windows.GetWindowThreadProcessId(windows.HWND(h), &r.PID)
		if p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, r.PID); err == nil {
			buf := make([]uint16, 1024)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(p, 0, &buf[0], &n) == nil {
				r.Exe = windows.UTF16ToString(buf[:n])
			}
			r.User, r.Integrity = owner(p)
			windows.CloseHandle(p)
		}
		id := struct {
			size uint32
			wnd  uintptr
			id   uint32
			guid windows.GUID
		}{wnd: h, id: 1}
		id.size = uint32(unsafe.Sizeof(id))
		var rect [4]int32
		hr, _, _ := iconRect.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&rect)))
		r.Icon = int32(hr) >= 0
	}
	return r
}

func owner(p windows.Handle) (user, integrity string) {
	var t windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &t); err != nil {
		return "", err.Error()
	}
	defer t.Close()
	if u, err := t.GetTokenUser(); err == nil {
		if name, domain, _, err := u.User.Sid.LookupAccount(""); err == nil {
			user = domain + `\` + name
		}
	}
	buf := make([]byte, 256)
	var n uint32
	if err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &buf[0], uint32(len(buf)), &n); err != nil {
		return user, err.Error()
	}
	return user, (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid.String()
}

func text(h uintptr) string {
	buf := make([]uint16, 64<<10)
	var n uintptr
	const getText, abortIfHung = 0x000D, 2
	sendTimeout.Call(h, getText, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])), abortIfHung, 3000, uintptr(unsafe.Pointer(&n)))
	return windows.UTF16ToString(buf)
}

// texts liest die Steuerelemente in der Reihenfolge, in der auch Tab und
// Bildschirmleser sie finden.
func texts(h uintptr, r *report) {
	const child, next = 5, 2
	var all []string
	for c, _, _ := getWindow.Call(h, child); c != 0; c, _, _ = getWindow.Call(c, next) {
		all = append(all, text(c))
	}
	r.Rows = map[string]string{}
	if len(all) == 0 {
		return
	}
	r.Title, all = all[0], all[1:]
	for i := 0; i < len(all); i++ {
		switch {
		case all[i] == "Technische Einzelheiten":
			r.Details = true
		case strings.HasPrefix(all[i], "Letzte Zeilen im Log") && i+1 < len(all):
			r.Log = all[i+1]
			return
		case i+1 < len(all):
			r.Rows[all[i]] = all[i+1]
			i++
		}
	}
}

func watch(until []string, limit time.Duration) ([]report, error) {
	var want []*regexp.Regexp
	for _, u := range until {
		re, err := regexp.Compile(u)
		if err != nil {
			return nil, err
		}
		want = append(want, re)
	}
	open := len(want)
	var out []report
	last := ""
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		h := find(0)
		if h == 0 {
			if last != "weg" {
				last = "weg"
				out = append(out, report{At: time.Now()})
			}
			continue
		}
		if !visible(h) {
			click(h)
		}
		r := look()
		texts(h, &r)
		log := r.Log
		r.Log = "" // je Stand zu lang
		b, _ := json.Marshal([]any{r.Title, r.Rows, r.PID, r.Icon})
		if string(b) != last {
			last = string(b)
			out = append(out, r)
		}
		for i, re := range want {
			if re != nil && (re.MatchString(r.Title+"\n"+join(r.Rows)) || re.MatchString(log)) {
				want[i] = nil
				open--
			}
		}
		if open == 0 && len(want) > 0 {
			break
		}
	}
	if h := find(0); h != 0 && visible(h) {
		click(h)
	}
	return out, nil
}

func join(rows map[string]string) string {
	var b strings.Builder
	for k, v := range rows {
		b.WriteString(k + ": " + v + "\n")
	}
	return b.String()
}

func attempt(dir string) access {
	a := access{Dir: dir}
	_, err := os.ReadDir(dir)
	a.Readable = err == nil
	p := filepath.Join(dir, "trayprobe.tmp")
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		f.Close()
		os.Remove(p)
		a.Writable = true
	}
	return a
}

func picture(h uintptr, path string) error {
	var r [4]int32
	windowRect.Call(h, uintptr(unsafe.Pointer(&r)))
	w, hh := int(r[2]-r[0]), int(r[3]-r[1])
	if w <= 0 || hh <= 0 {
		return errors.New("Fenster ohne Größe")
	}
	screen, _, _ := getDC.Call(0)
	dc, _, _ := createDC.Call(screen)
	bmp, _, _ := createBitmap.Call(screen, uintptr(w), uintptr(hh))
	selectObject.Call(dc, bmp)
	if ok, _, _ := printWindow.Call(h, dc, 2); ok == 0 {
		return errors.New("PrintWindow gescheitert")
	}
	info := [10]uint32{40, uint32(w), uint32(int32(-hh)), 1 | 32<<16}
	pix := make([]byte, w*hh*4)
	if n, _, _ := getDIBits.Call(dc, bmp, 0, uintptr(hh), uintptr(unsafe.Pointer(&pix[0])), uintptr(unsafe.Pointer(&info)), 0); n == 0 {
		return errors.New("GetDIBits gescheitert")
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, hh))
	for i := range w * hh {
		img.SetNRGBA(i%w, i/w, color.NRGBA{pix[4*i+2], pix[4*i+1], pix[4*i], 0xFF})
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	return errors.Join(png.Encode(f, img), f.Close())
}
