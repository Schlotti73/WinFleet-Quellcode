//go:build windows

package backupsvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// fakeClient ist ein Upload-Weg im Speicher.
type fakeClient struct {
	mu       sync.Mutex
	own      map[backup.Hash][]byte
	begins   []protocol.BackupBeginRequest
	ends     []protocol.BackupEndRequest
	commits  int
	report   *protocol.BackupReport
	beginErr error
	last     string
	progress []protocol.BackupProgress
	progErr  error
	packWait time.Duration
}

func newClient() *fakeClient { return &fakeClient{own: map[backup.Hash][]byte{}} }

func (f *fakeClient) BackupBegin(_ context.Context, req protocol.BackupBeginRequest) (protocol.BackupBeginResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := req.Validate(); err != nil {
		return protocol.BackupBeginResponse{}, err
	}
	f.begins = append(f.begins, req)
	if f.beginErr != nil {
		return protocol.BackupBeginResponse{}, f.beginErr
	}
	return protocol.BackupBeginResponse{RunID: "lauf", LastManifest: f.last}, nil
}

func (f *fakeClient) BackupEnd(_ context.Context, _ string, req protocol.BackupEndRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := req.Validate(); err != nil {
		return err
	}
	f.ends = append(f.ends, req)
	return nil
}

func (f *fakeClient) BackupHave(_ context.Context, _ string, hashes []string) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var miss []int
	for i, s := range hashes {
		h, err := backup.ParseHash(s)
		if err != nil {
			return nil, err
		}
		if _, ok := f.own[h]; !ok {
			miss = append(miss, i)
		}
	}
	return miss, nil
}

func (f *fakeClient) BackupProgress(_ context.Context, _ string, p protocol.BackupProgress) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := p.Validate(); err != nil {
		return err
	}
	f.progress = append(f.progress, p)
	return f.progErr
}

func (f *fakeClient) BackupPack(_ context.Context, _ string, body []byte) (protocol.BackupPackResponse, error) {
	time.Sleep(f.packWait)
	f.mu.Lock()
	defer f.mu.Unlock()
	r := protocol.NewBackupPackReader(bytes.NewReader(body))
	var resp protocol.BackupPackResponse
	for {
		c, err := r.Next()
		if errors.Is(err, io.EOF) {
			return resp, nil
		}
		if err != nil {
			return resp, err
		}
		resp.Chunks++
		resp.Uploaded += int64(len(c.Data))
		f.own[c.Hash] = bytes.Clone(c.Data)
	}
}

func (f *fakeClient) BackupCommit(_ context.Context, _ string, req protocol.BackupCommitRequest) (protocol.BackupCommitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := req.Validate(); err != nil {
		return protocol.BackupCommitResponse{}, err
	}
	var raw bytes.Buffer
	for _, s := range req.Manifest {
		h, _ := backup.ParseHash(s)
		raw.Write(f.own[h])
	}
	mr, err := manifest.NewReader(bytes.NewReader(raw.Bytes()))
	if err != nil {
		return protocol.BackupCommitResponse{}, err
	}
	sum := sha256.Sum256(raw.Bytes())
	f.commits++
	f.report = req.Report
	f.last = hex.EncodeToString(sum[:])
	return protocol.BackupCommitResponse{Snapshot: mr.Header().Snapshot.String(), ManifestSHA256: f.last}, nil
}

const cmdID = "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d"

const volGUID = "11111111-2222-3333-4444-555555555555"

type env struct {
	t       *testing.T
	s       *Service
	c       *fakeClient
	pol     protocol.BackupPolicy
	on      bool // Policy eingeschaltet
	now     time.Time
	battery bool
	metered bool
	closed  []bool
	snapErr error
	onSnap  func()
	opt     vss.Options
	setup   func(*vss.Set)
	mu      sync.Mutex
}

func newEnv(t *testing.T) *env {
	base := t.TempDir()
	root := filepath.Join(base, "vol")
	if err := os.MkdirAll(filepath.Join(root, "Daten"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Daten", "brief.txt"), []byte("Hallo Welt"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, c: newClient(), on: true, now: time.Date(2026, 12, 22, 21, 0, 0, 0, time.UTC)}
	e.setPolicy(func(*protocol.BackupPolicy) {})
	pc, _ := backup.NewID()
	vol := vss.Volume{Name: `\\?\Volume{` + volGUID + `}\`, GUID: volGUID, Label: "T:", Paths: []string{`T:\`}, FS: "NTFS"}
	e.s = &Service{
		Client: e.c, PC: pc, State: filepath.Join(base, "state"), AgentDir: `T:\ProgramData\wus`,
		Policy: func() (protocol.BackupPolicy, bool) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.pol, e.on
		},
		FS: backupjob.WinFS{},
		ListVolumes: func() ([]vss.Volume, error) {
			return []vss.Volume{vol, {GUID: "99999999-2222-3333-4444-555555555555", FS: "FAT32", Paths: []string{`U:\`}, Label: "U:"}}, nil
		},
		Snapshot: func(_ context.Context, vols []vss.Volume, opt vss.Options) (*vss.Set, error) {
			if e.onSnap != nil {
				e.onSnap()
			}
			if e.snapErr != nil {
				return nil, e.snapErr
			}
			if len(vols) != 1 || vols[0].GUID != volGUID {
				t.Errorf("Snapshot für %v", vols)
			}
			e.opt = opt
			set := vss.NewSet("set", e.clock(),
				[]vss.Snapshot{{Volume: vols[0], Device: `\\?\` + root}},
				[]vss.Writer{{Name: "System Writer", ID: "e8132975-6f93-4464-a53e-1050253ae220", State: "stable"}},
				func(ok bool) error { e.closed = append(e.closed, ok); return nil })
			if e.setup != nil {
				e.setup(set)
			}
			return set, nil
		},
		SystemDrive: 'T',
		OnBattery:   func() (bool, error) { e.mu.Lock(); defer e.mu.Unlock(); return e.battery, nil },
		Metered:     func() (bool, error) { e.mu.Lock(); defer e.mu.Unlock(); return e.metered, nil },
		Now:         e.clock,
		Loc:         time.UTC,
		CondEvery:   -1, // Windows-Uhr ist zu grob für kleine Abstände
	}
	if err := e.s.Open(); err != nil {
		t.Fatal(err)
	}
	e.s.started = e.now.Add(-time.Hour)
	return e
}

func (e *env) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func (e *env) setPolicy(f func(*protocol.BackupPolicy)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := protocol.DefaultBackupPolicy()
	f(&p)
	p.Version = p.Hash()
	if err := p.Validate(); err != nil {
		e.t.Fatal(err)
	}
	e.pol = p
}

// tick prüft einmal und führt einen fälligen Lauf aus.
func (e *env) tick() (trigger, bool) {
	e.t.Helper()
	tr, ok := e.s.due()
	if ok {
		e.s.run(context.Background(), tr)
	}
	return tr, ok
}

var allDays = []int{0, 1, 2, 3, 4, 5, 6}

func TestNoPolicyNothing(t *testing.T) {
	e := newEnv(t)
	e.on = false
	if _, err := e.s.Request(cmdID); !errors.Is(err, ErrOff) {
		t.Fatalf("Request ohne Policy: %v", err)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf ohne Policy")
	}
	if len(e.c.begins) != 0 {
		t.Fatal("ohne Policy beim Server gemeldet")
	}
}

func TestRequestRuns(t *testing.T) {
	e := newEnv(t)
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf ohne Fenster und ohne Anforderung")
	}
	if _, err := e.s.Request(cmdID); err != nil {
		t.Fatal(err)
	}
	tr, ok := e.tick()
	if !ok || tr.kind != protocol.BackupKindNow {
		t.Fatalf("kein Lauf nach Request: %+v %v", tr, ok)
	}
	if e.c.commits != 1 || len(e.c.ends) != 0 {
		t.Fatalf("commits %d ends %v", e.c.commits, e.c.ends)
	}
	b := e.c.begins[0]
	if b.Trigger != protocol.BackupTriggerNow || b.CommandID != cmdID || b.PolicyVersion != e.pol.Version {
		t.Fatalf("Begin %+v", b)
	}
	r := e.c.report
	if r.Kind != protocol.BackupKindNow || len(r.Writers) != 1 || len(r.VolumesSkipped) != 1 || r.Saved.Files != 1 {
		t.Fatalf("Bericht %+v", r)
	}
	if len(e.closed) != 1 || !e.closed[0] {
		t.Fatalf("Snapshots %v", e.closed)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("Anforderung zweimal ausgeführt")
	}
	// Der Stand bleibt über einen Neustart des Dienstes.
	s2 := &Service{State: e.s.State, Policy: e.s.Policy}
	if err := s2.Open(); err != nil {
		t.Fatal(err)
	}
	if s2.st.Requested || s2.st.LastStatus != outcomeDone {
		t.Fatalf("Stand nach Neustart %+v", s2.st)
	}
}

func TestWindowAndCatchUp(t *testing.T) {
	e := newEnv(t)
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Windows = []protocol.Window{{Days: allDays, Start: "22:00", Minutes: 120}}
		p.CatchUpMinutes = 15
	})
	if _, ok := e.tick(); ok { // 21:00, setzt Since
		t.Fatal("Lauf vor dem Fenster")
	}
	e.advance(90 * time.Minute) // 22:30
	tr, ok := e.tick()
	if !ok || tr.kind != protocol.BackupKindWindow || !tr.deadline.Equal(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("Fensterlauf %+v %v", tr, ok)
	}
	if b := e.c.begins[0]; b.Trigger != protocol.BackupTriggerSchedule {
		t.Fatalf("Begin %+v", b)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("Fenster zweimal gesichert")
	}
	// Nächster Tag: PC war im Fenster aus.
	e.advance(25 * time.Hour) // 23.12. 23:30, Fenster läuft noch
	e.advance(2 * time.Hour)  // 24.12. 01:30, vorbei
	e.s.started = e.clock().Add(-5 * time.Minute)
	if _, ok := e.tick(); ok {
		t.Fatal("Nachholen vor CatchUpMinutes")
	}
	e.s.started = e.clock().Add(-20 * time.Minute)
	tr, ok = e.tick()
	if !ok || tr.kind != protocol.BackupKindCatchUp || tr.deadline.Sub(e.clock()) != 2*time.Hour {
		t.Fatalf("Nachholen %+v %v", tr, ok)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("zweimal nachgeholt")
	}
}

func TestBatteryAndMetered(t *testing.T) {
	e := newEnv(t)
	e.s.Request(cmdID)
	e.battery = true
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf auf Akku")
	}
	e.battery, e.metered = false, true
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf über getaktete Verbindung")
	}
	e.setPolicy(func(p *protocol.BackupPolicy) { p.Metered = true })
	if _, ok := e.tick(); !ok {
		t.Fatal("kein Lauf, obwohl getaktete Verbindung erlaubt")
	}
}

func TestStopOnBatteryDuringRun(t *testing.T) {
	e := newEnv(t)
	e.s.Request(cmdID)
	e.onSnap = func() { e.mu.Lock(); e.battery = true; e.mu.Unlock() }
	if _, ok := e.tick(); !ok {
		t.Fatal("kein Lauf")
	}
	if e.c.commits != 0 || len(e.c.ends) != 1 {
		t.Fatalf("commits %d ends %v", e.c.commits, e.c.ends)
	}
	end := e.c.ends[0]
	if end.Status != protocol.BackupEndAborted || end.Reason != ReasonBattery || end.Report == nil {
		t.Fatalf("Ende %+v", end)
	}
	if !e.s.st.Requested {
		t.Fatal("Anforderung nach Abbruch auf Akku verloren")
	}
	if len(e.closed) != 1 || e.closed[0] {
		t.Fatalf("Snapshots %v", e.closed)
	}
}

func TestWindowEnd(t *testing.T) {
	e := newEnv(t)
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Windows = []protocol.Window{{Days: allDays, Start: "20:30", Minutes: 60}}
	})
	e.onSnap = func() { e.advance(time.Hour) } // Snapshot dauert bis nach dem Ende
	tr, ok := e.tick()
	if !ok || tr.kind != protocol.BackupKindWindow {
		t.Fatalf("Lauf %+v %v", tr, ok)
	}
	if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonWindowEnd {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	e.onSnap = nil
	e.s.started = e.clock().Add(-time.Hour)
	if _, ok := e.tick(); ok {
		t.Fatal("am Fensterende angehaltenes Fenster nachgeholt")
	}
}

func TestBeginBusy(t *testing.T) {
	e := newEnv(t)
	e.s.Request(cmdID)
	e.c.beginErr = &client.APIError{Status: 503, APIError: protocol.APIError{Code: protocol.ErrCodeBackupBusy}, RetryAfter: 600}
	if _, ok := e.tick(); !ok {
		t.Fatal("kein Versuch")
	}
	if w := e.s.st.NotBefore.Sub(e.clock()); w < 10*time.Minute || w > 12*time.Minute {
		t.Fatalf("Wartezeit %v", w)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("Versuch vor Retry-After")
	}
	e.c.beginErr = nil
	e.advance(13 * time.Minute)
	if _, ok := e.tick(); !ok || e.c.commits != 1 {
		t.Fatal("kein Lauf nach Retry-After")
	}
}

func TestVSSBusy(t *testing.T) {
	e := newEnv(t)
	e.s.Request(cmdID)
	e.snapErr = &vss.Error{Op: "DoSnapshotSet", HR: 0x80042316}
	e.tick()
	if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonVSSBusy || e.c.ends[0].Status != protocol.BackupEndAborted {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	if !e.s.st.Requested || !e.s.st.NotBefore.After(e.clock()) {
		t.Fatalf("Stand %+v", e.s.st)
	}
	e.snapErr = errors.New("kaputt")
	e.advance(time.Hour)
	e.tick()
	if len(e.c.ends) != 2 || e.c.ends[1].Status != protocol.BackupEndFailed || e.c.ends[1].Reason != ReasonVSS {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	if e.s.st.Requested {
		t.Fatal("gescheiterte Anforderung bleibt offen")
	}
}

func TestPauseForUpdateResumes(t *testing.T) {
	e := newEnv(t)
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Windows = []protocol.Window{{Days: allDays, Start: "20:30", Minutes: 120}}
	})
	e.s.UpdateGrace = time.Millisecond
	var resume func()
	done := make(chan struct{})
	e.onSnap = func() {
		go func() { resume = e.s.PauseForUpdate(context.Background()); close(done) }()
		for e.s.stop.Load().(string) != ReasonAgentUpdate {
			time.Sleep(time.Millisecond)
		}
	}
	tr, ok := e.tick()
	if !ok || tr.kind != protocol.BackupKindWindow {
		t.Fatalf("Lauf %+v %v", tr, ok)
	}
	<-done
	if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonAgentUpdate {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	if !e.s.st.Resume {
		t.Fatal("kein Fortsetzen vorgemerkt")
	}
	e.onSnap = nil
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf während der Pause")
	}
	// Nach dem Update beginnt der neue Dienst mit dem gespeicherten Stand.
	resume()
	tr, ok = e.tick()
	if !ok || tr.kind != protocol.BackupKindResume || tr.orig != protocol.BackupKindWindow || !tr.deadline.Equal(time.Date(2026, 12, 22, 22, 30, 0, 0, time.UTC)) {
		t.Fatalf("Fortsetzen %+v %v", tr, ok)
	}
	if e.c.commits != 1 || e.c.report.Kind != protocol.BackupKindResume {
		t.Fatalf("commits %d", e.c.commits)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("Fenster nach Fortsetzen erneut gesichert")
	}
}

func TestPauseWithoutRun(t *testing.T) {
	e := newEnv(t)
	resume := e.s.PauseForUpdate(context.Background())
	e.s.Request(cmdID)
	if _, ok := e.tick(); ok {
		t.Fatal("Lauf während der Pause")
	}
	resume()
	if _, ok := e.tick(); !ok {
		t.Fatal("kein Lauf nach der Pause")
	}
}

func TestRunLoop(t *testing.T) {
	e := newEnv(t)
	e.s.Every = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { e.s.Run(ctx); close(stopped) }()
	if _, err := e.s.Request(cmdID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.c.mu.Lock()
		n := e.c.commits
		e.c.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Request weckt den Dienst nicht")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-stopped
}

// TestPauseForUpdateResumesNow: Ein angehaltenes „Jetzt sichern“ meldet
// sich nach dem Update wieder als now mit demselben Auftrag, nicht als
// Zeitplan (VM-Probe B2).
func TestPauseForUpdateResumesNow(t *testing.T) {
	e := newEnv(t)
	e.s.UpdateGrace = time.Millisecond
	if _, err := e.s.Request(cmdID); err != nil {
		t.Fatal(err)
	}
	var resume func()
	done := make(chan struct{})
	e.onSnap = func() {
		go func() { resume = e.s.PauseForUpdate(context.Background()); close(done) }()
		for e.s.stop.Load().(string) != ReasonAgentUpdate {
			time.Sleep(time.Millisecond)
		}
	}
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindNow {
		t.Fatalf("Lauf %+v %v", tr, ok)
	}
	<-done
	e.onSnap = nil
	if e.s.st.Requested || !e.s.st.Resume || e.s.st.ResumeID != cmdID {
		t.Fatalf("Stand %+v", e.s.st)
	}
	resume()
	tr, ok := e.tick()
	if !ok || tr.kind != protocol.BackupKindResume || tr.orig != protocol.BackupKindNow {
		t.Fatalf("Fortsetzen %+v %v", tr, ok)
	}
	if len(e.c.begins) != 2 {
		t.Fatalf("Begin %+v", e.c.begins)
	}
	if b := e.c.begins[1]; b.Trigger != protocol.BackupTriggerNow || b.CommandID != cmdID {
		t.Fatalf("Begin des Fortsetzens %+v", b)
	}
	if e.c.commits != 1 || e.c.report.Kind != protocol.BackupKindResume {
		t.Fatalf("commits %d", e.c.commits)
	}
	if _, ok := e.tick(); ok {
		t.Fatal("nach dem Fortsetzen noch ein Lauf")
	}
}

// E38: Ein abgebrochener Lauf beginnt im selben Fenster nicht neu, wohl aber
// im nächsten; eine fremde Lauf-ID trifft nichts.
func TestCancelWindow(t *testing.T) {
	e := newEnv(t)
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Windows = []protocol.Window{{Days: allDays, Start: "20:30", Minutes: 120}}
	})
	if got := e.s.Cancel("lauf"); !strings.Contains(got, "nicht mehr") {
		t.Fatalf("ohne Lauf: %s", got)
	}
	var detail []string
	e.onSnap = func() {
		detail = append(detail, e.s.Cancel(""), e.s.Cancel("anderer"), e.s.Cancel("lauf"), e.s.Cancel("lauf"))
	}
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindWindow {
		t.Fatalf("Lauf %+v %v", tr, ok)
	}
	if len(detail) != 4 || !strings.Contains(detail[0], "nicht mehr") || !strings.Contains(detail[1], "nicht mehr") ||
		detail[2] != "Sicherung wird angehalten" || !strings.Contains(detail[3], "schon") {
		t.Fatalf("Antworten %q", detail)
	}
	if len(e.c.ends) != 1 || e.c.ends[0].Status != protocol.BackupEndAborted || e.c.ends[0].Reason != ReasonCancelled || e.c.commits != 0 {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	if e.s.st.LastStatus != ReasonCancelled {
		t.Errorf("Stand %+v", e.s.st)
	}
	e.onSnap = nil
	for _, d := range []time.Duration{time.Minute, 30 * time.Minute, 2 * time.Hour} { // im Fenster und danach
		e.advance(d)
		if tr, ok := e.tick(); ok {
			t.Fatalf("nach dem Abbruch neu begonnen: %+v", tr)
		}
	}
	// Ein Neustart des Dienstes ändert daran nichts.
	again := &Service{State: e.s.State, Now: e.clock, Loc: time.UTC, Policy: e.s.Policy}
	if err := again.Open(); err != nil {
		t.Fatal(err)
	}
	again.started = e.now.Add(-time.Hour)
	if tr, ok := again.due(); ok {
		t.Fatalf("nach dem Neustart neu begonnen: %+v", tr)
	}
	e.advance(22 * time.Hour)
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindWindow || e.c.commits != 1 {
		t.Fatalf("nächstes Fenster %+v %v, commits %d", tr, ok, e.c.commits)
	}
}

// E38: „Jetzt sichern“ verfällt mit dem Abbruch, auch das offene Fenster.
// Eine neue Anforderung danach gilt, selbst solange der Lauf noch ausläuft.
func TestCancelNow(t *testing.T) {
	e := newEnv(t)
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Windows = []protocol.Window{{Days: allDays, Start: "20:30", Minutes: 120}}
	})
	e.s.Request(cmdID)
	e.onSnap = func() { e.s.Cancel("lauf") }
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindNow {
		t.Fatalf("Lauf %+v %v", tr, ok)
	}
	if tr, ok := e.tick(); ok {
		t.Fatalf("nach dem Abbruch neu begonnen: %+v", tr)
	}
	e.s.Request(cmdID)
	e.onSnap = func() { e.s.Cancel("lauf"); e.s.Request(cmdID) }
	e.tick()
	e.onSnap = nil
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindNow || e.c.commits != 1 {
		t.Fatalf("neue Anforderung %+v %v, commits %d", tr, ok, e.c.commits)
	}
}

// E38: Hält der Lauf nicht von selbst an, endet er nach ForceAfter, und zwar
// als abgebrochen und nicht als Ende des Dienstes.
func TestCancelForced(t *testing.T) {
	e := newEnv(t)
	e.s.ForceAfter = 20 * time.Millisecond
	e.s.Snapshot = func(ctx context.Context, _ []vss.Volume, _ vss.Options) (*vss.Set, error) {
		e.s.Cancel("lauf")
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e.s.Request(cmdID)
	e.tick()
	if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonCancelled || e.c.ends[0].Status != protocol.BackupEndAborted {
		t.Fatalf("Ende %+v", e.c.ends)
	}
	if tr, ok := e.tick(); ok {
		t.Fatalf("nach dem Abbruch neu begonnen: %+v", tr)
	}
}

// I7: Auch ein erzwungenes Ende vor einem Agent-Update meldet das Update als
// Grund, und der Lauf geht danach weiter.
func TestPauseForUpdateForced(t *testing.T) {
	e := newEnv(t)
	e.s.UpdateGrace, e.s.ForceAfter = time.Millisecond, 20*time.Millisecond
	done := make(chan func(), 1)
	snap := e.s.Snapshot
	e.s.Snapshot = func(ctx context.Context, _ []vss.Volume, _ vss.Options) (*vss.Set, error) {
		go func() { done <- e.s.PauseForUpdate(context.Background()) }()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e.s.Request(cmdID)
	e.tick()
	(<-done)()
	if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonAgentUpdate || !e.s.st.Resume || e.s.st.ResumeID != cmdID {
		t.Fatalf("Ende %+v, Stand %+v", e.c.ends, e.s.st)
	}
	e.s.Snapshot = snap
	if tr, ok := e.tick(); !ok || tr.kind != protocol.BackupKindResume {
		t.Fatalf("nicht fortgesetzt: %+v %v", tr, ok)
	}
}

// E38: Ein Abbruch gewinnt gegen ein Agent-Update, das auf den Lauf wartet;
// nach dem Update wird nichts fortgesetzt.
func TestCancelBeatsUpdate(t *testing.T) {
	for _, first := range []string{"abbruch", "update"} {
		e := newEnv(t)
		e.s.UpdateGrace = time.Millisecond
		done := make(chan func(), 1)
		pause := func() { go func() { done <- e.s.PauseForUpdate(context.Background()) }() }
		e.onSnap = func() {
			if first == "abbruch" {
				e.s.Cancel("lauf")
				pause()
				time.Sleep(30 * time.Millisecond)
				return
			}
			pause()
			for e.s.stop.Load().(string) != ReasonAgentUpdate {
				time.Sleep(time.Millisecond)
			}
			e.s.Cancel("lauf")
		}
		e.s.Request(cmdID)
		e.tick()
		(<-done)()
		if len(e.c.ends) != 1 || e.c.ends[0].Reason != ReasonCancelled || e.s.st.Resume || e.s.st.Requested {
			t.Errorf("%s zuerst: Ende %+v, Stand %+v", first, e.c.ends, e.s.st)
		}
		if tr, ok := e.tick(); ok {
			t.Errorf("%s zuerst: neu begonnen %+v", first, tr)
		}
	}
}

// E35: Der Lauf meldet Fortschritt. Ein Fehler dabei hält ihn nicht auf, und
// ein Server ohne den Schritt (404) wird nur einmal gefragt.
func TestProgressReported(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		once bool
	}{
		{"gemeldet", nil, false},
		{"Server gestört", errors.New("Verbindung getrennt"), false},
		{"alter Server", &client.APIError{Status: http.StatusNotFound, APIError: protocol.APIError{Code: "not_found"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.c.progErr, e.c.packWait = c.err, 100*time.Millisecond
			e.s.ProgressEvery = 5 * time.Millisecond
			if _, err := e.s.Request(cmdID); err != nil {
				t.Fatal(err)
			}
			if _, ok := e.tick(); !ok || e.c.commits != 1 {
				t.Fatalf("Lauf: %v, Abschlüsse %d", ok, e.c.commits)
			}
			n := len(e.c.progress)
			if n == 0 || c.once != (n == 1) {
				t.Fatalf("%d Meldungen", n)
			}
			last := e.c.progress[n-1]
			if !c.once && (last.Total.Files != 1 || last.Total.Bytes != 10 || last.Done != last.Total || last.Read != 10) {
				t.Errorf("letzte Meldung: %+v", last)
			}
			time.Sleep(30 * time.Millisecond)
			if len(e.c.progress) != n {
				t.Error("Meldungen nach dem Ende des Laufs")
			}
		})
	}
}
