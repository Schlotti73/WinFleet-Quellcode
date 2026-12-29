//go:build windows

package backupsvc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

const agentExe = `C:\Program Files\WinFleet\winfleet-agent.exe`

// fakeDefender spielt Defender nach.
type fakeDefender struct {
	mu        sync.Mutex
	list      []string
	idle      bool // Echtzeitschutz aus
	busy      int  // so oft läuft noch ein anderes Skript
	addErr    error
	removeErr error
	onAdd     func()
	adds      int
	open      int
}

func (f *fakeDefender) Open() (Defender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy > 0 {
		f.busy--
		return nil, runner.ErrBusy
	}
	f.open++
	return f, nil
}

func (f *fakeDefender) Release() { f.mu.Lock(); f.open--; f.mu.Unlock() }

func (f *fakeDefender) Check(_ context.Context, p string) (bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.idle, slices.Contains(f.list, p), nil
}

func (f *fakeDefender) Add(_ context.Context, p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adds++
	if f.onAdd != nil {
		f.onAdd()
	}
	f.list = append(f.list, p) // auch bei addErr: Zeitlimit nach dem Eintragen
	return f.addErr
}

func (f *fakeDefender) Remove(ctx context.Context, p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if f.removeErr != nil {
		return f.removeErr
	}
	f.list = slices.DeleteFunc(f.list, func(x string) bool { return x == p })
	return nil
}

func (f *fakeDefender) has() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.list, agentExe)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Error("vergeblich gewartet: " + what)
}

// newDefEnv ist eine Umgebung mit dem Wert mode in der Policy; der erste Lauf
// wartet vor dem Lesen auf until.
func newDefEnv(t *testing.T, mode string, until func(e *env, f *fakeDefender)) (*env, *fakeDefender, string) {
	e, f := newEnv(t), &fakeDefender{}
	e.s.Exe, e.s.OpenDefender, e.s.ExclusionEvery = agentExe, f.Open, 5*time.Millisecond
	e.setPolicy(func(p *protocol.BackupPolicy) { p.DefenderExclusion = mode })
	e.s.Background = func(run func()) {
		if until != nil {
			until(e, f)
			until = nil
		}
		run()
	}
	if _, err := e.s.Request(cmdID); err != nil {
		t.Fatal(err)
	}
	return e, f, filepath.Join(e.s.State, exclusionFile)
}

func noNote(t *testing.T, e *env, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || e.s.excluded != nil {
		t.Errorf("Vermerk übrig: %v %+v", err, e.s.excluded)
	}
}

func TestExclusionFirstRunOnly(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(e *env, f *fakeDefender) { waitFor(t, "Ausnahme", f.has) })
	f.busy = 3 // erst läuft noch ein anderes Skript
	f.onAdd = func() {
		if _, err := os.Stat(path); err != nil {
			t.Error("Ausnahme vor dem Vermerk gesetzt")
		}
	}
	e.tick()
	if e.c.commits != 1 || f.has() || f.adds != 1 || f.open != 0 {
		t.Fatalf("commits %d, Ausnahmen %v, gesetzt %d, offen %d", e.c.commits, f.list, f.adds, f.open)
	}
	if !e.c.report.DefenderExclusion {
		t.Error("Bericht ohne Ausnahme")
	}
	noNote(t, e, path)
	// Mit einem Stand gibt es ohne die Einstellung keine Ausnahme mehr.
	e.s.Background = func(run func()) { time.Sleep(50 * time.Millisecond); run() }
	e.s.Request(cmdID)
	e.tick()
	if e.c.commits != 2 || f.adds != 1 || e.c.report.DefenderExclusion {
		t.Fatalf("zweiter Lauf: commits %d, gesetzt %d, Bericht %v", e.c.commits, f.adds, e.c.report.DefenderExclusion)
	}
}

// Auf Wunsch gilt sie bei jedem Lauf und verschwindet jedes Mal wieder.
func TestExclusionAlways(t *testing.T) {
	excluded := func(e *env, f *fakeDefender) { waitFor(t, "Ausnahme", f.has) }
	e, f, path := newDefEnv(t, protocol.DefenderAlways, excluded)
	for n := 1; n <= 3; n++ {
		e.tick()
		if e.c.commits != n || f.adds != n || f.has() || !e.c.report.DefenderExclusion {
			t.Fatalf("Lauf %d: commits %d, gesetzt %d, Ausnahmen %v", n, e.c.commits, f.adds, f.list)
		}
		noNote(t, e, path)
		e.s.Background = func(run func()) {
			if e.c.commits == n {
				excluded(e, f)
			}
			run()
		}
		e.s.Request(cmdID)
	}
}

// Ein Server vor 0.10.1 nennt das Feld nicht: keine Ausnahme und nichts davon
// im Bericht, den er sonst ablehnte.
func TestExclusionOldServer(t *testing.T) {
	e, f, path := newDefEnv(t, "", func(*env, *fakeDefender) { time.Sleep(50 * time.Millisecond) })
	e.tick()
	if e.c.commits != 1 || f.adds != 0 || e.c.report.DefenderExclusion {
		t.Fatalf("commits %d, gesetzt %d", e.c.commits, f.adds)
	}
	noNote(t, e, path)
}

// Eine von Hand gesetzte Ausnahme bleibt stehen.
func TestExclusionForeignStays(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(*env, *fakeDefender) { time.Sleep(50 * time.Millisecond) })
	f.list = []string{agentExe}
	e.tick()
	if e.c.commits != 1 || f.adds != 0 || !f.has() {
		t.Fatalf("commits %d, gesetzt %d, Ausnahmen %v", e.c.commits, f.adds, f.list)
	}
	noNote(t, e, path)
}

func TestExclusionWithoutRealtime(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(*env, *fakeDefender) { time.Sleep(50 * time.Millisecond) })
	f.idle = true
	e.tick()
	if e.c.commits != 1 || f.adds != 0 {
		t.Fatalf("commits %d, gesetzt %d", e.c.commits, f.adds)
	}
	noNote(t, e, path)
}

// Scheitert das Setzen, läuft die Sicherung ohne; was doch eingetragen wurde,
// verschwindet wieder.
func TestExclusionAddFails(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(*env, *fakeDefender) { time.Sleep(50 * time.Millisecond) })
	f.addErr = runner.ErrTimeout
	e.tick()
	if e.c.commits != 1 || f.adds != 1 || f.has() || e.c.report.DefenderExclusion {
		t.Fatalf("commits %d, gesetzt %d, Ausnahmen %v", e.c.commits, f.adds, f.list)
	}
	noNote(t, e, path)
}

// Schaltet jemand die Einstellung während des Laufs aus, endet die Ausnahme.
func TestExclusionPolicyOffMidRun(t *testing.T) {
	e, _, path := newDefEnv(t, protocol.DefenderFirst, func(e *env, f *fakeDefender) {
		waitFor(t, "Ausnahme", f.has)
		e.setPolicy(func(*protocol.BackupPolicy) {})
		waitFor(t, "Ende der Ausnahme", func() bool { return !f.has() })
	})
	e.tick()
	if e.c.commits != 1 || !e.c.report.DefenderExclusion {
		t.Fatalf("commits %d, Bericht %+v", e.c.commits, e.c.report)
	}
	noNote(t, e, path)
}

// Endet der Dienst mitten im Lauf, ist die Ausnahme danach trotzdem weg.
func TestExclusionShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(e *env, f *fakeDefender) {
		waitFor(t, "Ausnahme", f.has)
		cancel()
	})
	tr, ok := e.s.due()
	if !ok {
		t.Fatal("kein Lauf fällig")
	}
	e.s.run(ctx, tr)
	if e.c.commits != 0 || f.has() {
		t.Fatalf("commits %d, Ausnahmen %v", e.c.commits, f.list)
	}
	noNote(t, e, path)
}

// Nach einem Absturz entfernt der nächste Start die Ausnahme, auch ohne
// Sicherungs-Policy, und versucht es mit Abstand erneut.
func TestExclusionAfterCrash(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, func(e *env, f *fakeDefender) { waitFor(t, "Ausnahme", f.has) })
	f.removeErr = errors.New("Defender antwortet nicht")
	e.tick()
	if !f.has() {
		t.Fatal("ohne Ausnahme")
	}
	e.on = false
	s2 := &Service{State: e.s.State, Policy: e.s.Policy, Exe: agentExe, OpenDefender: f.Open, Now: e.clock}
	if err := s2.Open(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s2.tidyExclusion(ctx) // scheitert noch
	f.removeErr = nil
	s2.tidyExclusion(ctx) // zu früh
	if !f.has() {
		t.Fatal("ohne Abstand erneut versucht")
	}
	e.advance(DefaultRetry)
	f.busy = 1
	s2.tidyExclusion(ctx) // anderes Skript
	if !f.has() {
		t.Fatal("trotz anderem Skript")
	}
	s2.tidyExclusion(ctx)
	if f.has() {
		t.Fatal("nicht entfernt")
	}
	e.s.excluded = s2.excluded
	noNote(t, e, path)
}

// Scheitert schon der Snapshot, kommt es gar nicht zur Ausnahme.
func TestExclusionNotBeforeSnapshot(t *testing.T) {
	e, f, path := newDefEnv(t, protocol.DefenderFirst, nil)
	e.snapErr = &vss.Error{}
	e.tick()
	if f.adds != 0 {
		t.Fatal("Ausnahme ohne Lauf")
	}
	noNote(t, e, path)
}

func TestClearExclusion(t *testing.T) {
	dir, f := t.TempDir(), &fakeDefender{list: []string{agentExe}}
	s := &Service{State: dir, Exe: agentExe, OpenDefender: f.Open}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	if err := ClearExclusion(context.Background(), dir, agentExe, s.Log, func() (Defender, error) {
		t.Error("ohne Vermerk geöffnet")
		return f.Open()
	}); err != nil || !f.has() {
		t.Fatalf("ohne Vermerk: %v %v", err, f.list)
	}
	os.WriteFile(filepath.Join(dir, exclusionFile), []byte("\x00\x00"), 0o600) // Stromausfall
	if err := ClearExclusion(context.Background(), dir, agentExe, s.Log, f.Open); err != nil || f.has() {
		t.Fatalf("mit unlesbarem Vermerk: %v %v", err, f.list)
	}
}
