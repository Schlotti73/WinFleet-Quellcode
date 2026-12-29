package tray

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"time"
)

// Proc ist ein laufendes Symbol in einer Sitzung.
type Proc interface {
	// Send ersetzt den noch nicht geschriebenen Status und wartet nie.
	Send(line []byte)
	// Stuck meldet, seit wann ein Schreiben hängt (0: hängt nicht).
	Stuck() time.Duration
	// Close beendet das Symbol, indem es seine Eingabe schließt.
	Close()
	Kill()
	Done() <-chan struct{}
}

// Manager hält in jeder Sitzung mit angemeldetem Nutzer ein Symbol am Leben,
// solange die Einstellung es verlangt. Er blockiert nie, und was hier
// scheitert, betrifft nur das Symbol.
type Manager struct {
	Enabled  func() bool
	Status   func() Status
	Sessions func() ([]uint32, error)
	// Prepare legt die eigene Kopie an, Cleanup beendet Reste und löscht sie.
	Prepare func() error
	Cleanup func() error
	Start   func(session uint32) (Proc, error)
	Log     *slog.Logger
	Now     func() time.Time

	procs    map[uint32]*entry
	ready    bool // Kopie liegt bereit
	clean    bool // Kopie ist entfernt
	notUntil time.Time
	looked   time.Time
	last     []byte
}

type entry struct {
	proc    Proc
	started time.Time
	wait    time.Duration // Abstand zum nächsten Start, wächst
	next    time.Time     // nächster Start, wenn proc nil ist
}

const (
	tick        = 2 * time.Second
	lookEvery   = 5 * time.Second
	firstWait   = 5 * time.Second
	maxWait     = 10 * time.Minute
	stableAfter = 2 * time.Minute
	maxStuck    = 30 * time.Second
	prepareWait = 5 * time.Minute
	closeWait   = 2 * time.Second
)

// Run läuft, bis ctx endet, und beendet dann alle Symbole.
func (m *Manager) Run(ctx context.Context) {
	if m.Now == nil {
		m.Now = time.Now
	}
	m.procs = map[uint32]*entry{}
	defer m.stopAll()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.step()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) step() {
	now := m.Now()
	if !m.Enabled() {
		m.off(now)
		return
	}
	m.clean = false
	if !m.ready {
		if now.Before(m.notUntil) {
			return
		}
		if err := m.Prepare(); err != nil {
			m.Log.Warn("Symbol im Infobereich nicht bereit", "err", err, "erneut_in", prepareWait)
			m.notUntil = now.Add(prepareWait)
			return
		}
		m.ready, m.notUntil, m.looked = true, time.Time{}, time.Time{}
	}
	m.reap(now)
	if m.looked.IsZero() || now.Sub(m.looked) >= lookEvery || now.Before(m.looked) {
		m.looked = now
		m.start(now)
	}
	m.send()
}

func (m *Manager) off(now time.Time) {
	m.stopAll()
	m.ready, m.last = false, nil
	if m.clean || now.Before(m.notUntil) {
		return
	}
	if err := m.Cleanup(); err != nil {
		m.Log.Warn("Kopie des Symbols nicht entfernt", "err", err)
		m.notUntil = now.Add(prepareWait)
		return
	}
	m.clean, m.notUntil = true, time.Time{}
}

// reap verbucht beendete Symbole und beendet hängende.
func (m *Manager) reap(now time.Time) {
	for id, e := range m.procs {
		if e.proc == nil {
			continue
		}
		select {
		case <-e.proc.Done():
			e.proc.Close()
			e.proc = nil
			if now.Sub(e.started) >= stableAfter {
				e.wait = 0
			}
			m.later(e, now)
			m.Log.Info("Symbol im Infobereich beendet", "sitzung", id, "erneut_in", e.wait)
		default:
			if e.proc.Stuck() >= maxStuck {
				m.Log.Warn("Symbol im Infobereich antwortet nicht, wird beendet", "sitzung", id)
				e.proc.Kill()
			}
		}
	}
}

func (m *Manager) later(e *entry, now time.Time) {
	e.wait = min(max(firstWait, 2*e.wait), maxWait)
	e.next = now.Add(e.wait)
}

func (m *Manager) start(now time.Time) {
	ids, err := m.Sessions()
	if err != nil {
		m.Log.Debug("Sitzungen nicht lesbar", "err", err)
		return
	}
	there := map[uint32]bool{}
	for _, id := range ids {
		there[id] = true
		e := m.procs[id]
		if e == nil {
			e = &entry{}
			m.procs[id] = e
		}
		if e.proc != nil || now.Before(e.next) {
			continue
		}
		p, err := m.Start(id)
		if err != nil {
			m.later(e, now)
			m.Log.Warn("Symbol im Infobereich nicht gestartet", "sitzung", id, "err", err, "erneut_in", e.wait)
			continue
		}
		m.Log.Info("Symbol im Infobereich gestartet", "sitzung", id)
		e.proc, e.started = p, now
		m.last = nil // auch das neue braucht den Stand
	}
	// Abgemeldet: Windows beendet das Symbol mit der Sitzung.
	for id, e := range m.procs {
		if !there[id] && e.proc == nil {
			delete(m.procs, id)
		}
	}
}

func (m *Manager) send() {
	running := false
	for _, e := range m.procs {
		running = running || e.proc != nil
	}
	if !running {
		return
	}
	b, err := json.Marshal(m.Status())
	if err != nil || bytes.Equal(b, m.last) {
		return
	}
	m.last = b
	line := append(bytes.Clone(b), '\n')
	for _, e := range m.procs {
		if e.proc != nil {
			e.proc.Send(line)
		}
	}
}

// stopAll schließt alle Eingaben und wartet kurz; was dann noch läuft, wird
// beendet, damit kein Symbol ein Update oder Deinstallieren aufhält.
func (m *Manager) stopAll() {
	for _, e := range m.procs {
		if e.proc != nil {
			e.proc.Close()
		}
	}
	timeout := time.After(closeWait)
	late := false
	for id, e := range m.procs {
		if e.proc != nil {
			if !late {
				select {
				case <-e.proc.Done():
				case <-timeout:
					late = true
				}
			}
			e.proc.Kill() // schon beendet: ohne Wirkung
		}
		delete(m.procs, id)
	}
}
