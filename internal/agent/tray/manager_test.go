package tray

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeProc struct {
	lines  []string
	stuck  time.Duration
	closed bool
	killed bool
	deaf   bool // beachtet das Ende der Eingabe nicht
	done   chan struct{}
}

func (p *fakeProc) end() {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
}
func (p *fakeProc) Send(b []byte)        { p.lines = append(p.lines, string(b)) }
func (p *fakeProc) Stuck() time.Duration { return p.stuck }
func (p *fakeProc) Close() {
	p.closed = true
	if !p.deaf {
		p.end()
	}
}
func (p *fakeProc) Kill()                 { p.killed = true; p.end() }
func (p *fakeProc) Done() <-chan struct{} { return p.done }

type bench struct {
	*Manager
	now      time.Time
	on       bool
	status   Status
	sessions []uint32
	started  map[uint32][]*fakeProc
	startErr error
	prepared int
	cleaned  int
}

func newBench() *bench {
	b := &bench{now: noon, on: true, started: map[uint32][]*fakeProc{}, status: Status{State: StateReady}}
	b.Manager = &Manager{
		Enabled: func() bool { return b.on }, Status: func() Status { return b.status },
		Sessions: func() ([]uint32, error) { return slices.Clone(b.sessions), nil },
		Prepare:  func() error { b.prepared++; return nil }, Cleanup: func() error { b.cleaned++; return nil },
		Start: func(id uint32) (Proc, error) {
			if b.startErr != nil {
				return nil, b.startErr
			}
			p := &fakeProc{done: make(chan struct{})}
			b.started[id] = append(b.started[id], p)
			return p, nil
		},
		Now: func() time.Time { return b.now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		procs: map[uint32]*entry{},
	}
	return b
}

// run lässt den Verwalter so lange laufen.
func (b *bench) run(d time.Duration) {
	for end := b.now.Add(d); b.now.Before(end); b.now = b.now.Add(tick) {
		b.step()
	}
}

func TestManagerOff(t *testing.T) {
	b := newBench()
	b.on, b.sessions = false, []uint32{1}
	b.run(time.Minute)
	if len(b.started) != 0 || b.prepared != 0 || b.cleaned != 1 {
		t.Errorf("aus: gestartet %d, Kopien %d, aufgeräumt %d", len(b.started), b.prepared, b.cleaned)
	}
}

func TestManagerSessions(t *testing.T) {
	b := newBench()
	b.run(10 * time.Second)
	if len(b.started) != 0 {
		t.Fatal("ohne Nutzer gestartet")
	}
	b.sessions = []uint32{1}
	b.run(10 * time.Second)
	b.sessions = []uint32{1, 3}
	b.run(10 * time.Second)
	if len(b.started[1]) != 1 || len(b.started[3]) != 1 || b.prepared != 1 {
		t.Fatalf("gestartet: %d und %d, Kopien %d", len(b.started[1]), len(b.started[3]), b.prepared)
	}
	// Das zweite bekommt den Stand, obwohl er sich nicht geändert hat; ohne
	// Änderung geht sonst nichts hinaus.
	one, two := b.started[1][0], b.started[3][0]
	if len(one.lines) != 2 || len(two.lines) != 1 {
		t.Errorf("Zeilen: %d und %d", len(one.lines), len(two.lines))
	}
	b.status.Short = "neu"
	b.run(tick)
	last := one.lines[len(one.lines)-1]
	var st Status
	if err := json.Unmarshal([]byte(last), &st); err != nil || st.Short != "neu" || strings.Count(last, "\n") != 1 {
		t.Errorf("letzte Zeile %q: %v", last, err)
	}
	// Abmelden und wieder anmelden: sofort ein neues, ohne Wartezeit.
	two.end()
	b.sessions = []uint32{1}
	b.run(20 * time.Second)
	b.sessions = []uint32{1, 3}
	b.run(6 * time.Second)
	if len(b.started[3]) != 2 {
		t.Errorf("nach neuer Anmeldung %d Starts", len(b.started[3]))
	}
	// Abschalten beendet alle und räumt auf.
	b.on = false
	b.run(tick)
	if !one.closed || b.cleaned != 1 || len(b.procs) != 0 {
		t.Errorf("Abschalten: geschlossen %v, aufgeräumt %d, übrig %d", one.closed, b.cleaned, len(b.procs))
	}
	b.on = true
	b.run(tick)
	if len(b.started[1]) != 2 || b.prepared != 2 {
		t.Errorf("wieder an: %d Starts, %d Kopien", len(b.started[1]), b.prepared)
	}
}

// Stürzt das Symbol ständig ab, wächst der Abstand; der Dienst startet es
// nicht im Sekundentakt.
func TestManagerBackoff(t *testing.T) {
	b := newBench()
	b.sessions = []uint32{1}
	for range 1800 { // eine Stunde
		b.run(tick)
		for _, p := range b.started[1] {
			p.end()
		}
	}
	if n := len(b.started[1]); n < 5 || n > 15 {
		t.Errorf("%d Starts in einer Stunde", n)
	}
	b = newBench()
	b.sessions, b.startErr = []uint32{1}, errors.New("kein Token")
	b.run(time.Minute)
	b.startErr = nil
	b.run(time.Minute)
	if len(b.started[1]) != 1 {
		t.Errorf("nach dem Fehler %d Starts", len(b.started[1]))
	}
}

func TestManagerStuck(t *testing.T) {
	b := newBench()
	b.sessions = []uint32{1}
	b.run(tick)
	p := b.started[1][0]
	p.deaf, p.stuck = true, maxStuck
	b.run(20 * time.Second)
	if !p.killed || len(b.started[1]) != 2 {
		t.Errorf("hängendes Symbol: beendet %v, Starts %d", p.killed, len(b.started[1]))
	}
	// Reagiert es nicht auf das Ende, wird es nach kurzer Zeit beendet.
	p = b.started[1][1]
	p.deaf = true
	start := time.Now()
	b.stopAll()
	if !p.killed || time.Since(start) > closeWait+time.Second {
		t.Errorf("Ende: beendet %v nach %s", p.killed, time.Since(start))
	}
}
