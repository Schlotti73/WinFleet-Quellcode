package tray

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NewManager verwaltet die Symbole für die Datei des Dienstes. sessions nennt
// die Sitzungen mit angemeldetem Nutzer.
func NewManager(serviceExe string, sessions func() ([]uint32, error), enabled func() bool, status func() Status, log *slog.Logger) *Manager {
	dir := Dir(serviceExe)
	return &Manager{
		Enabled: enabled, Status: status, Sessions: sessions, Log: log,
		Prepare: func() error { _, err := ensureCopy(serviceExe, dir); return err },
		Cleanup: func() error { return Remove(dir) },
		Start:   func(id uint32) (Proc, error) { return startInSession(id, filepath.Join(dir, fileName)) },
	}
}

// startInSession startet das Symbol mit den Rechten des Nutzers der Sitzung;
// bei Administratoren ist das ihr eingeschränktes Token. Braucht SYSTEM.
func startInSession(id uint32, exe string) (Proc, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return nil, fmt.Errorf("Token des Nutzers: %w", err)
	}
	defer tok.Close()
	return start(tok, exe)
}

// start startet exe tray. Ohne Token läuft es als aktueller Nutzer (Test).
func start(tok windows.Token, exe string) (Proc, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	p, err := create(tok, exe, windows.Handle(r.Fd()))
	if err != nil {
		w.Close()
		return nil, err
	}
	return newProc(p, w), nil
}

func create(tok windows.Token, exe string, stdin windows.Handle) (windows.Handle, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, err
	}
	var env *uint16
	if tok != 0 {
		// Umgebung des Nutzers, nicht die des Dienstes.
		if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
			return 0, fmt.Errorf("Umgebung des Nutzers: %w", err)
		}
		defer windows.DestroyEnvironmentBlock(env)
	}
	// Nur die Leseseite wird vererbt, durch die Liste an keinen anderen
	// Prozess. Die Schreibseite bleibt beim Dienst: Endet er, sieht das
	// Symbol das Ende seiner Eingabe.
	if err := windows.SetHandleInformation(stdin, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return 0, err
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return 0, err
	}
	defer attrs.Delete()
	handles := []windows.Handle{stdin}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles[0])); err != nil {
		return 0, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return 0, err
	}
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, Command}))
	if err != nil {
		return 0, err
	}
	dir, err := windows.UTF16PtrFromString(sys)
	if err != nil {
		return 0, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop, si.Flags, si.StdInput = desktop, windows.STARTF_USESTDHANDLES, stdin
	// Ohne Konsole, sonst liefe in jeder Sitzung zusätzlich ein conhost.
	const flags = windows.DETACHED_PROCESS | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT
	var pi windows.ProcessInformation
	if tok != 0 {
		err = windows.CreateProcessAsUser(tok, app, line, nil, nil, true, flags, env, dir, &si.StartupInfo, &pi)
	} else {
		err = windows.CreateProcess(app, line, nil, nil, true, flags, nil, dir, &si.StartupInfo, &pi)
	}
	if err != nil {
		return 0, fmt.Errorf("%s starten: %w", exe, err)
	}
	windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}

type proc struct {
	lines chan []byte
	quit  chan struct{}
	done  chan struct{}
	once  sync.Once

	mu    sync.Mutex
	h     windows.Handle // 0: beendet
	since time.Time      // Beginn des laufenden Schreibens
}

func newProc(h windows.Handle, w io.WriteCloser) *proc {
	p := &proc{lines: make(chan []byte, 1), quit: make(chan struct{}), done: make(chan struct{}), h: h}
	go func() {
		windows.WaitForSingleObject(h, windows.INFINITE)
		p.mu.Lock()
		windows.CloseHandle(h)
		p.h = 0
		p.mu.Unlock()
		close(p.done)
	}()
	go func() {
		defer w.Close()
		for {
			select {
			case <-p.quit:
				return
			case <-p.done:
				return
			case b := <-p.lines:
				p.writing(time.Now())
				_, err := w.Write(b)
				p.writing(time.Time{})
				if err != nil {
					return
				}
			}
		}
	}()
	return p
}

func (p *proc) writing(at time.Time) {
	p.mu.Lock()
	p.since = at
	p.mu.Unlock()
}

// Send hat nur einen Aufrufer (Manager.step).
func (p *proc) Send(line []byte) {
	select {
	case <-p.lines: // überholt
	default:
	}
	p.lines <- line
}

func (p *proc) Stuck() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.since.IsZero() {
		return 0
	}
	return time.Since(p.since)
}

func (p *proc) Close() { p.once.Do(func() { close(p.quit) }) }

func (p *proc) Kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h != 0 {
		windows.TerminateProcess(p.h, 1)
	}
}

func (p *proc) Done() <-chan struct{} { return p.done }
