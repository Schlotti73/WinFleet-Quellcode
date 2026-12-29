package jobs

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type memSink struct {
	mu sync.Mutex
	m  map[string]protocol.Result
}

func newSink() *memSink { return &memSink{m: map[string]protocol.Result{}} }

func (s *memSink) Put(r protocol.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[r.CommandID]; !ok {
		s.m[r.CommandID] = r
	}
	return nil
}

func (s *memSink) get(id string) (protocol.Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[id]
	return r, ok
}

type execFunc func(context.Context, protocol.Command, any) Outcome

func (f execFunc) Execute(ctx context.Context, c protocol.Command, p any) Outcome {
	return f(ctx, c, p)
}

func cmd(t *testing.T, name protocol.Name, params any, life time.Duration) protocol.Command {
	c, err := protocol.NewCommand(protocol.NewID(), name, params, time.Now(), life)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func accept(t *testing.T, q *Queue, c protocol.Command) {
	t.Helper()
	if err := q.Record(c, nil, protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}, c.ExpiresAt); err != nil {
		t.Fatal(err)
	}
}

func waitResult(t *testing.T, s *memSink, id string) protocol.Result {
	t.Helper()
	for range 200 {
		if r, ok := s.get(id); ok {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("kein Ergebnis für %s", id)
	return protocol.Result{}
}

func TestOneAtATimeInOrder(t *testing.T) {
	sink := newSink()
	var mu sync.Mutex
	running, maxRunning := 0, 0
	var order []string
	exec := execFunc(func(_ context.Context, c protocol.Command, _ any) Outcome {
		mu.Lock()
		running++
		maxRunning = max(maxRunning, running)
		order = append(order, c.ID)
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return Outcome{Status: protocol.AckDone}
	})
	q, err := Open(filepath.Join(t.TempDir(), "jobs.json"), exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { q.Run(ctx); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	var ids []string
	for range 4 {
		c := cmd(t, protocol.CmdInventoryScan, nil, time.Hour)
		ids = append(ids, c.ID)
		accept(t, q, c)
	}
	for _, id := range ids {
		waitResult(t, sink, id)
	}
	mu.Lock()
	defer mu.Unlock()
	if maxRunning != 1 {
		t.Fatalf("%d Aufträge gleichzeitig", maxRunning)
	}
	for i := range ids {
		if order[i] != ids[i] {
			t.Fatal("Reihenfolge nicht eingehalten")
		}
	}
}

func TestKnownSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	q, _ := Open(path, execFunc(func(context.Context, protocol.Command, any) Outcome { return Outcome{Status: protocol.AckDone} }), newSink(), quiet, nil)
	c := cmd(t, protocol.CmdWUScan, nil, time.Hour)
	accept(t, q, c)
	q2, err := Open(path, nil, newSink(), quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := q2.Known(c.ID); !ok || a.Status != protocol.AckAccepted {
		t.Fatal("bekannte ID nach Neustart vergessen; Befehl liefe doppelt")
	}
	if q2.Pending() != 1 {
		t.Fatal("wartender Auftrag nach Neustart verloren")
	}
	// Erneute Zustellung reiht nicht doppelt ein.
	accept(t, q2, c)
	if q2.Pending() != 1 {
		t.Fatal("doppelt eingereiht")
	}
}

func TestInterruptedJobReportedNotRepeated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	started := make(chan struct{})
	block := execFunc(func(ctx context.Context, _ protocol.Command, _ any) Outcome {
		close(started)
		<-ctx.Done()
		return Outcome{Status: protocol.AckFailed}
	})
	q, _ := Open(path, block, newSink(), quiet, nil)
	c := cmd(t, protocol.CmdWingetUpgrade, protocol.PackageParams{ID: "Mozilla.Firefox"}, time.Hour)
	accept(t, q, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	<-started
	cancel() // Dienst wird mitten im Auftrag beendet
	<-done

	ran := false
	sink := newSink()
	q2, err := Open(path, execFunc(func(context.Context, protocol.Command, any) Outcome {
		ran = true
		return Outcome{Status: protocol.AckDone}
	}), sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := sink.get(c.ID)
	if !ok || r.Status != protocol.AckFailed || r.Error != protocol.ErrCodeInterrupted {
		t.Fatalf("Unterbrechung nicht gemeldet: %+v", r)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	q2.Run(ctx2)
	if ran {
		t.Fatal("unterbrochener Auftrag wurde wiederholt")
	}
}

func TestExpiredInQueueNotExecuted(t *testing.T) {
	sink := newSink()
	ran := false
	q, _ := Open(filepath.Join(t.TempDir(), "jobs.json"), execFunc(func(context.Context, protocol.Command, any) Outcome {
		ran = true
		return Outcome{Status: protocol.AckDone}
	}), sink, quiet, nil)
	c := cmd(t, protocol.CmdWUScan, nil, 50*time.Millisecond)
	accept(t, q, c)
	time.Sleep(80 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	q.Run(ctx)
	if ran {
		t.Fatal("abgelaufener Auftrag ausgeführt")
	}
	if r, _ := sink.get(c.ID); r.Status != protocol.AckExpired {
		t.Fatalf("Status %s", r.Status)
	}
}

func TestRejectedRememberedNotQueued(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "jobs.json"), nil, newSink(), quiet, nil)
	c := protocol.Command{ID: protocol.NewID(), Name: "shell.exec", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	q.Record(c, nil, protocol.Ack{CommandID: c.ID, Status: protocol.AckRejected}, c.ExpiresAt)
	if q.Pending() != 0 {
		t.Fatal("abgelehnter Befehl eingereiht")
	}
	if a, ok := q.Known(c.ID); !ok || a.Status != protocol.AckRejected {
		t.Fatal("Ablehnung nicht gemerkt")
	}
}

func TestBrokenStateRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	os.WriteFile(path, []byte("{kaputt"), 0o600)
	if _, err := Open(path, nil, newSink(), quiet, nil); err == nil {
		t.Fatal("unlesbarer Zustand stillschweigend verworfen")
	}
}

func TestIdleRunsOnlyWhenEmptyAndCountsAsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	var mu sync.Mutex
	inJob, overlap := false, false
	exec := execFunc(func(ctx context.Context, c protocol.Command, p any) Outcome {
		mu.Lock()
		inJob = true
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		inJob = false
		mu.Unlock()
		return Outcome{Status: protocol.AckDone}
	})
	sink := newSink()
	q, err := Open(path, exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	idleRuns := make(chan bool, 10)
	q.Idle = func(ctx context.Context) {
		mu.Lock()
		if inJob {
			overlap = true
		}
		mu.Unlock()
		idleRuns <- q.Busy()
	}
	c := cmd(t, protocol.CmdInventoryScan, nil, time.Hour)
	accept(t, q, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	select {
	case busy := <-idleRuns:
		if !busy {
			t.Error("Busy ist während Idle falsch")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Idle lief nicht")
	}
	if _, ok := sink.get(c.ID); !ok {
		t.Error("Idle lief vor dem wartenden Auftrag")
	}
	cancel()
	<-done
	if overlap {
		t.Error("Idle lief gleichzeitig mit einem Auftrag")
	}
}

// M5: Lokale Aufträge tragen ihren Auslöser bis ins Ergebnis.
func TestLocalJobTrigger(t *testing.T) {
	sink := newSink()
	var gotMeta *Meta
	exec := execFunc(func(ctx context.Context, _ protocol.Command, _ any) Outcome {
		gotMeta = MetaFrom(ctx)
		return Outcome{Status: protocol.AckDone}
	})
	q, err := Open(filepath.Join(t.TempDir(), "jobs.json"), exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := cmd(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, 24*time.Hour)
	info := &protocol.ScheduleInfo{Kind: protocol.RunKindCatchUp}
	if err := q.EnqueueLocal(c, Meta{Trigger: protocol.TriggerSchedule, Schedule: info}); err != nil {
		t.Fatal(err)
	}
	if !q.Has(protocol.CmdRunNow) {
		t.Error("Has")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.Run(ctx)
	r := waitResult(t, sink, c.ID)
	if r.Trigger != protocol.TriggerSchedule || gotMeta == nil || gotMeta.Schedule.Kind != protocol.RunKindCatchUp {
		t.Errorf("%+v %+v", r, gotMeta)
	}
}

// M6: Ein Auftrag, der vor einem Neustart Suspend aufruft, wird danach
// genau einmal mit seinem Stand fortgesetzt.
func TestSuspendAndResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	sink := newSink()
	c := cmd(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartReboot}}, time.Second)

	// Erster Lauf: Suspend, dann endet der Dienst (Neustart).
	ctx, cancel := context.WithCancel(context.Background())
	suspended := make(chan struct{})
	exec := execFunc(func(ctx context.Context, _ protocol.Command, _ any) Outcome {
		if ResumeFrom(ctx) != nil {
			t.Error("erster Lauf mit Fortsetzungsdaten")
		}
		if err := Suspend(ctx, []byte(`{"phase":"rebooting"}`)); err != nil {
			t.Error(err)
		}
		close(suspended)
		<-ctx.Done()
		return Outcome{Status: protocol.AckFailed}
	})
	q, err := Open(path, exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	accept(t, q, c)
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	<-suspended
	cancel()
	<-done
	if _, ok := sink.get(c.ID); ok {
		t.Fatal("Ergebnis vor dem Neustart")
	}

	// Nach dem Neustart: fortgesetzt, obwohl die Ablaufzeit vorbei ist.
	time.Sleep(1100 * time.Millisecond)
	var resume string
	exec2 := execFunc(func(ctx context.Context, _ protocol.Command, _ any) Outcome {
		resume = string(ResumeFrom(ctx))
		if err := Suspend(ctx, []byte(`{}`)); err == nil {
			t.Error("zweites Suspend erlaubt")
		}
		return Outcome{Status: protocol.AckDone, Detail: "nach Neustart"}
	})
	q2, err := Open(path, exec2, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go q2.Run(ctx2)
	r := waitResult(t, sink, c.ID)
	if r.Status != protocol.AckDone || resume != `{"phase":"rebooting"}` {
		t.Errorf("%+v %q", r, resume)
	}
}

// Wird ein fortgesetzter Auftrag erneut unterbrochen, kommt er als
// unterbrochen an statt in einer Schleife.
func TestResumeOnlyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	sink := newSink()
	c := cmd(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartReboot}}, time.Hour)
	st := state{Jobs: []job{{Command: c, State: stateSuspended, Resume: []byte(`{}`), Resumes: 1}}, Known: map[string]known{}}
	b, _ := json.Marshal(st)
	os.WriteFile(path, b, 0o600)
	if _, err := Open(path, execFunc(nil), sink, quiet, nil); err != nil {
		t.Fatal(err)
	}
	if r, ok := sink.get(c.ID); !ok || r.Error != protocol.ErrCodeInterrupted {
		t.Errorf("%+v", r)
	}
}

// E38: Ein Befehl für Direct läuft sofort, auch neben einem laufenden Auftrag
// und während Hold, genau einmal je ID und mit Ergebnis im Spool.
func TestDirectBypassesQueue(t *testing.T) {
	sink := newSink()
	busy, release := make(chan struct{}), make(chan struct{})
	exec := execFunc(func(_ context.Context, c protocol.Command, _ any) Outcome {
		close(busy)
		<-release
		return Outcome{Status: protocol.AckDone}
	})
	path := filepath.Join(t.TempDir(), "jobs.json")
	q, err := Open(path, exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	q.Direct = func(c protocol.Command, params any) (Outcome, bool) {
		p, ok := params.(*protocol.BackupCancelParams)
		if !ok {
			return Outcome{}, false
		}
		n++
		return Outcome{Status: protocol.AckDone, Detail: p.Run}, true
	}
	var hold atomic.Bool
	q.Hold = hold.Load
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	long := cmd(t, protocol.CmdInventoryScan, nil, time.Hour)
	accept(t, q, long)
	<-busy
	hold.Store(true)
	run := "0123456789abcdef0123456789abcdef"
	c := cmd(t, protocol.CmdBackupCancel, protocol.BackupCancelParams{Run: run}, time.Hour)
	ack := protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}
	for range 2 {
		if err := q.Record(c, &protocol.BackupCancelParams{Run: run}, ack, c.ExpiresAt); err != nil {
			t.Fatal(err)
		}
	}
	if r, ok := sink.get(c.ID); !ok || r.Detail != run || n != 1 || q.Pending() != 1 {
		t.Fatalf("Ergebnis %+v %v, %d-mal, %d wartend", r, ok, n, q.Pending())
	}
	// Abgelehnt oder abgelaufen: nicht ausführen.
	bad := cmd(t, protocol.CmdBackupCancel, protocol.BackupCancelParams{Run: run}, time.Hour)
	if err := q.Record(bad, nil, protocol.Ack{CommandID: bad.ID, Status: protocol.AckExpired}, bad.ExpiresAt); err != nil || n != 1 {
		t.Fatalf("abgelaufener Befehl: %v, %d-mal", err, n)
	}
	close(release)
	waitResult(t, sink, long.ID)
	cancel()
	<-done
	// Nach einem Neustart bleibt die ID bekannt.
	q2, err := Open(path, exec, sink, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := q2.Known(c.ID); !ok {
		t.Fatal("ID nach dem Neustart unbekannt")
	}
}
