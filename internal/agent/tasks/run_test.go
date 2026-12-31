package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/reboot"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/wu"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// fakeSystem simuliert Neustartstatus, Nutzer und shutdown.exe.
type fakeSystem struct {
	mu        sync.Mutex
	pending   bool
	users     int
	boot      time.Time
	shutdowns []int
	comments  []string
	onReboot  func()
}

func (f *fakeSystem) RebootPending() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending, nil
}
func (f *fakeSystem) BootTime() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.boot }
func (f *fakeSystem) Users() (int, error) { f.mu.Lock(); defer f.mu.Unlock(); return f.users, nil }
func (f *fakeSystem) Shutdown(d int, c string) error {
	f.mu.Lock()
	f.shutdowns = append(f.shutdowns, d)
	f.comments = append(f.comments, c)
	cb := f.onReboot
	f.mu.Unlock()
	if cb != nil {
		go cb()
	}
	return nil
}

// wuScripts antwortet auf Inventar (leer) und Windows Update.
type wuScripts struct {
	mu      sync.Mutex
	scans   [][]byte
	install []byte
	calls   []string
	ids     []string // UpdateIDs je Installation, mit "!" bei angehakten
}

func (s *wuScripts) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, script)
	switch script {
	case ps.Inventory:
		return runner.Result{Data: []byte(`{"packages":[]}`)}, nil
	case ps.WUScan:
		b := s.scans[0]
		if len(s.scans) > 1 {
			s.scans = s.scans[1:]
		}
		return runner.Result{Data: b}, nil
	case ps.WUInstall:
		p := params.(map[string]any)
		mark := ""
		if p["chosen"] == true {
			mark = "!"
		}
		s.ids = append(s.ids, mark+strings.Join(p["update_ids"].([]string), ","))
		return runner.Result{Data: s.install}, nil
	}
	return runner.Result{}, nil
}

func wuData(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "wu", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type memSink struct {
	mu sync.Mutex
	m  map[string]protocol.Result
}

func (s *memSink) Put(r protocol.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[r.CommandID]; !ok {
		s.m[r.CommandID] = r
	}
	return nil
}

func (s *memSink) wait(t *testing.T, id string) protocol.Result {
	t.Helper()
	for range 300 {
		s.mu.Lock()
		r, ok := s.m[id]
		s.mu.Unlock()
		if ok {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("kein Ergebnis für %s", id)
	return protocol.Result{}
}

// Fenster rund um die Uhr, damit ein Lauf von Hand im Fenster liegt.
func alwaysWindow(rule string) protocol.Policy {
	p := protocol.DefaultPolicy()
	p.Windows = []protocol.Window{{Days: []int{0, 1, 2, 3, 4, 5, 6}, Start: "00:00", Minutes: 1440}}
	p.Reboot = rule
	p.Exclusions = []protocol.Exclusion{{Kind: protocol.ExclusionKB, Target: "KB5070001", Source: protocol.SourcePC}}
	p.Version = p.Hash()
	return p
}

type rig struct {
	t      *testing.T
	path   string
	sink   *memSink
	sys    *fakeSystem
	sc     *wuScripts
	au     *fakeAutoUpdate
	pol    protocol.Policy
	cancel context.CancelFunc
	done   chan struct{}
}

func newRig(t *testing.T, pol protocol.Policy) *rig {
	return &rig{t: t, path: filepath.Join(t.TempDir(), "jobs.json"), sink: &memSink{m: map[string]protocol.Result{}},
		sys: &fakeSystem{boot: time.Now().Add(-time.Hour)}, pol: pol,
		sc: &wuScripts{scans: [][]byte{wuData(t, "scan.json")}, install: wuData(t, "install.json")}}
}

// start öffnet die Warteschlange (wie ein Start des Dienstes) und lässt sie
// laufen.
func (r *rig) start() *jobs.Queue {
	w, _ := newWinget(r.t, &scripts{t: r.t, inventory: []byte(`{"packages":[]}`)})
	w.Engine.Scripts = r.sc
	w.WU = wu.New(r.sc, quiet)
	if r.au != nil {
		w.AutoUpdate = r.au
	}
	w.System = r.sys
	w.Policy = func() protocol.Policy { return r.pol }
	w.RebootGrace = func(int) time.Duration { return 300 * time.Millisecond }
	d := New()
	w.Register(d)
	q, err := jobs.Open(r.path, d, r.sink, quiet, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() { q.Run(ctx); close(r.done) }()
	return q
}

func (r *rig) stop() { r.cancel(); <-r.done }

func enqueue(t *testing.T, q *jobs.Queue, name protocol.Name, params any) string {
	c, err := protocol.NewCommand(protocol.NewID(), name, params, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Record(c, nil, protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}, c.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	return c.ID
}

func runData(t *testing.T, r protocol.Result) protocol.RunData {
	var d protocol.RunData
	if err := json.Unmarshal(r.Data, &d); err != nil {
		t.Fatalf("%v: %s", err, r.Data)
	}
	return d
}

var allParts = protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget, protocol.PartWU, protocol.PartReboot}}

// Vollständiger Lauf ohne angemeldeten Nutzer: installieren, neu starten,
// nach dem Neustart einmal nachinstallieren und melden.
func TestRunRebootAndResume(t *testing.T) {
	r := newRig(t, alwaysWindow(protocol.RebootWhenNoUser))
	// Zweite Suche nach dem Neustart: nichts mehr offen.
	r.sc.scans = append(r.sc.scans, []byte(`{"result_code":2,"hresult":0,"updates":[],"reboot_pending":false}`))
	q := r.start()
	rebooted := make(chan struct{})
	r.sys.onReboot = func() { close(rebooted) }
	id := enqueue(t, q, protocol.CmdRunNow, allParts)
	select {
	case <-rebooted:
	case <-time.After(5 * time.Second):
		t.Fatal("kein Neustart")
	}
	if r.sys.shutdowns[0] != reboot.QuickSeconds {
		t.Errorf("Frist %v", r.sys.shutdowns)
	}
	// Der Dienst endet mit dem Neustart; Windows startet neu.
	time.Sleep(50 * time.Millisecond)
	r.stop()
	r.sys.boot = time.Now()
	r.sys.pending = false
	r.start()
	defer r.stop()
	res := r.sink.wait(t, id)
	d := runData(t, res)
	if d.Reboot == nil || d.Reboot.Reboot.State != protocol.RebootDone || d.Reboot.Reboot.Reason != "" {
		t.Fatalf("Neustart: %+v", d.Reboot)
	}
	if d.WU == nil || !strings.Contains(d.WU.Detail, "nach Neustart") {
		t.Errorf("WU nach dem Neustart: %+v", d.WU)
	}
	// Das fehlgeschlagene .NET-Update bleibt fehlgeschlagen (der zweite
	// Durchgang fand es nicht mehr, also bleibt das erste Ergebnis).
	failed := 0
	for _, p := range d.WU.Packages {
		if p.Failed() {
			failed++
		}
	}
	if failed != 1 || res.Status != protocol.AckFailed || res.Error != protocol.ErrCodePackageFailed {
		t.Errorf("Ergebnis %s/%s, %d fehlgeschlagen", res.Status, res.Error, failed)
	}
	if len(r.sys.shutdowns) != 1 {
		t.Errorf("%d Neustarts", len(r.sys.shutdowns))
	}
}

// Angehakte Updates (E48): Nach dem Neustart kommt nur das Funktionsupdate
// dran, das darauf wartete. Alles andere, was offen ist, bleibt liegen.
func TestChosenAndReboot(t *testing.T) {
	const cu, feature = "77777777-7777-7777-7777-777777777777", "44444444-4444-4444-4444-444444444444"
	for name, c := range map[string]struct{ updates, want []string }{
		"mit Funktionsupdate": {[]string{feature, cu}, []string{"!" + cu, "!" + feature}},
		"ohne":                {[]string{cu}, []string{"!" + cu}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, alwaysWindow(protocol.RebootWhenNoUser))
			q := r.start()
			rebooted := make(chan struct{})
			r.sys.onReboot = func() { close(rebooted) }
			id := enqueue(t, q, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU, protocol.PartReboot}, Updates: c.updates})
			select {
			case <-rebooted:
			case <-time.After(5 * time.Second):
				t.Fatal("kein Neustart")
			}
			time.Sleep(50 * time.Millisecond)
			r.stop()
			r.sys.boot = time.Now()
			r.start()
			d := runData(t, r.sink.wait(t, id))
			r.stop()
			if !slices.Equal(r.sc.ids, c.want) {
				t.Errorf("installiert %q, erwartet %q", r.sc.ids, c.want)
			}
			if d.Reboot == nil || d.Reboot.Reboot.State != protocol.RebootDone || len(d.WU.Packages) != len(c.updates) {
				t.Errorf("%+v %+v", d.Reboot, d.WU)
			}
		})
	}
}

// Nach dem Neustart weiter ausstehend: kein zweiter Neustart.
func TestNoSecondReboot(t *testing.T) {
	r := newRig(t, alwaysWindow(protocol.RebootWhenNoUser))
	q := r.start()
	rebooted := make(chan struct{})
	r.sys.onReboot = func() { close(rebooted) }
	id := enqueue(t, q, protocol.CmdRunNow, allParts)
	<-rebooted
	time.Sleep(50 * time.Millisecond)
	r.stop()
	r.sys.boot, r.sys.pending = time.Now(), true
	r.start()
	defer r.stop()
	d := runData(t, r.sink.wait(t, id))
	if d.Reboot.Reboot.State != protocol.RebootDone || d.Reboot.Reboot.Reason != reboot.ReasonSecondReboot || len(r.sys.shutdowns) != 1 {
		t.Errorf("%+v, %d Neustarts", d.Reboot.Reboot, len(r.sys.shutdowns))
	}
}

func TestRebootRules(t *testing.T) {
	cases := []struct {
		name     string
		rule     string
		users    int
		window   bool
		shutdown int // erwartete Frist, 0 = keiner
		reason   string
	}{
		{"when_no_user angemeldet", protocol.RebootWhenNoUser, 1, true, 0, reboot.ReasonUserLoggedOn},
		{"never", protocol.RebootNever, 0, true, 0, reboot.ReasonRuleNever},
		{"außerhalb des Fensters", protocol.RebootAlwaysWarn, 0, false, 0, reboot.ReasonOutsideWindow},
		{"always_with_warning angemeldet", protocol.RebootAlwaysWarn, 2, true, reboot.WarnSeconds, reboot.ReasonAborted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol := alwaysWindow(c.rule)
			if !c.window {
				pol.Windows = nil
				pol.Version = pol.Hash()
			}
			r := newRig(t, pol)
			r.sys.users, r.sys.pending = c.users, true
			q := r.start()
			defer r.stop()
			id := enqueue(t, q, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartReboot}})
			d := runData(t, r.sink.wait(t, id))
			if d.Reboot.Reboot.Reason != c.reason {
				t.Errorf("%+v", d.Reboot.Reboot)
			}
			switch {
			case c.shutdown == 0 && len(r.sys.shutdowns) != 0:
				t.Errorf("unerwarteter Neustart %v", r.sys.shutdowns)
			case c.shutdown != 0 && (len(r.sys.shutdowns) != 1 || r.sys.shutdowns[0] != c.shutdown || !strings.Contains(r.sys.comments[0], "15 Minuten")):
				t.Errorf("Neustart %v %v", r.sys.shutdowns, r.sys.comments)
			}
		})
	}
}

// Neustart von Hand: wirkt auch außerhalb des Fensters und warnt
// angemeldete Nutzer 15 Minuten.
func TestManualReboot(t *testing.T) {
	pol := protocol.DefaultPolicy()
	r := newRig(t, pol)
	r.sys.users = 1
	q := r.start()
	rebooted := make(chan struct{})
	r.sys.onReboot = func() { close(rebooted) }
	id := enqueue(t, q, protocol.CmdSystemReboot, protocol.RebootParams{DelaySeconds: 0})
	<-rebooted
	if r.sys.shutdowns[0] != reboot.WarnSeconds {
		t.Errorf("Frist %v", r.sys.shutdowns)
	}
	time.Sleep(50 * time.Millisecond)
	r.stop()
	r.sys.boot = time.Now()
	r.start()
	defer r.stop()
	res := r.sink.wait(t, id)
	if res.Status != protocol.AckDone || !strings.Contains(res.Detail, "neu gestartet") {
		t.Errorf("%+v", res)
	}
}

func TestWUScanCommand(t *testing.T) {
	r := newRig(t, alwaysWindow(protocol.RebootNever))
	q := r.start()
	defer r.stop()
	id := enqueue(t, q, protocol.CmdWUScan, nil)
	res := r.sink.wait(t, id)
	var d protocol.WUScanData
	json.Unmarshal(res.Data, &d)
	install := 0
	for _, u := range d.Updates {
		if u.Outcome == "" {
			install++
		}
	}
	if res.Status != protocol.AckDone || len(d.Updates) != 9 || install != 3 {
		t.Errorf("%+v %d", res, install)
	}
	for _, c := range r.sc.calls {
		if c == ps.WUInstall {
			t.Error("wu.scan hat installiert")
		}
	}
}

// fakeAutoUpdate liefert der Reihe nach die Antworten von Ensure.
type fakeAutoUpdate struct {
	mu      sync.Mutex
	answers []error // nil: geändert, errNoChange: schon richtig
	calls   int
}

var errNoChange = errors.New("schon richtig")

func (f *fakeAutoUpdate) Ensure() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.answers[min(f.calls, len(f.answers)-1)]
	f.calls++
	switch a {
	case nil:
		return true, nil
	case errNoChange:
		return false, nil
	}
	return false, a
}

// E19: Vor dem Teil Windows Update prüft der Agent die automatische
// Installation von Windows. Eine Korrektur steht im Ergebnis; ein Fehler
// dabei hält die Installation nicht auf. wu.scan installiert nicht und
// prüft deshalb nicht.
func TestAutoUpdateBeforeWU(t *testing.T) {
	r := newRig(t, alwaysWindow(protocol.RebootNever))
	r.au = &fakeAutoUpdate{answers: []error{nil, errNoChange, errors.New("Zugriff verweigert")}}
	q := r.start()
	defer r.stop()

	wuOnly := protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU}}
	d := runData(t, r.sink.wait(t, enqueue(t, q, protocol.CmdRunNow, wuOnly)))
	if d.WU == nil || d.WU.AutoUpdate != protocol.AutoUpdateReset || !strings.Contains(d.WU.Detail, "wieder abgeschaltet") {
		t.Fatalf("korrigiert: %+v", d.WU)
	}

	d = runData(t, r.sink.wait(t, enqueue(t, q, protocol.CmdRunNow, wuOnly)))
	if d.WU.AutoUpdate != "" || strings.Contains(d.WU.Detail, "automatische Installation") {
		t.Fatalf("unverändert: %+v", d.WU)
	}

	res := r.sink.wait(t, enqueue(t, q, protocol.CmdWUInstall, protocol.WUInstallParams{}))
	var p protocol.PartResult
	json.Unmarshal(res.Data, &p)
	if p.AutoUpdate != protocol.AutoUpdateFailed || !strings.Contains(p.Detail, "Zugriff verweigert") {
		t.Fatalf("Fehler: %+v", p)
	}
	installs := 0
	for _, c := range r.sc.calls {
		if c == ps.WUInstall {
			installs++
		}
	}
	if installs != 3 {
		t.Errorf("%d Installationen, erwartet 3 (auch nach dem Fehler)", installs)
	}

	r.sink.wait(t, enqueue(t, q, protocol.CmdWUScan, nil))
	if r.au.calls != 3 {
		t.Errorf("Ensure %d-mal aufgerufen, erwartet 3 (nicht bei wu.scan)", r.au.calls)
	}
}

// E34: Die Suche läuft täglich im Leerlauf, installiert nichts und hält den
// Stand für den Server fest. Ausnahmen wendet erst der Server an.
func TestDailyUpdates(t *testing.T) {
	sc := &wuScripts{scans: [][]byte{wuData(t, "scan.json")}, install: wuData(t, "install.json")}
	w, _ := newWinget(t, &scripts{t: t})
	w.WU = wu.New(sc, quiet)
	w.Policy = func() protocol.Policy { return alwaysWindow(protocol.RebootNever) }
	path := filepath.Join(t.TempDir(), "updates.json")
	var err error
	if w.Updates, err = wu.OpenStatus(path, quiet); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.Now = func() time.Time { return now }
	ctx := context.Background()
	w.DailyUpdates(ctx)
	if len(sc.calls) != 0 {
		t.Fatal("Suche direkt nach dem Start")
	}
	now = now.Add(3 * time.Minute)
	w.DailyUpdates(ctx)
	w.DailyUpdates(ctx)
	st := w.Updates.Current()
	open := 0
	for _, u := range st.Updates {
		if u.Skipped == "" {
			open++
		}
	}
	// 3 würden installiert, dazu das mit KB5070001 ausgenommene.
	if len(sc.calls) != 1 || len(st.Updates) != 9 || open != 4 || !st.CheckedAt.Equal(now) {
		t.Fatalf("Aufrufe %v, offen %d, Stand %+v", sc.calls, open, st)
	}

	// Ein Fehlschlag behält das Ergebnis, der nächste Versuch kommt nach
	// einer Stunde, auch nach einem Neustart des Dienstes.
	checked := now
	sc.scans = [][]byte{[]byte(`{"result_code":0,"hresult":-2145107924,"updates":[]}`)}
	now = now.Add(25 * time.Hour)
	w.DailyUpdates(ctx)
	if w.Updates, err = wu.OpenStatus(path, quiet); err != nil {
		t.Fatal(err)
	}
	w.DailyUpdates(ctx)
	st = w.Updates.Current()
	if len(sc.calls) != 2 || st.Error != "search_failed" || !strings.Contains(st.Detail, "0x8024402C") || len(st.Updates) != 9 || !st.CheckedAt.Equal(checked) {
		t.Fatalf("nach Fehlschlag: %v %+v", sc.calls, st)
	}
	sc.scans = [][]byte{wuData(t, "scan.json")}
	now = now.Add(time.Hour)
	w.DailyUpdates(ctx)
	if st = w.Updates.Current(); len(sc.calls) != 3 || st.Error != "" || !st.CheckedAt.Equal(now) {
		t.Fatalf("Wiederholung: %v %+v", sc.calls, st)
	}

	// Ein Lauf schreibt den Stand selbst fort: Installiertes fehlt danach.
	res := w.wuRun(ctx, w.excludedKB(nil), nil)
	installed := 0
	for _, p := range res.Part.Packages {
		if p.Outcome == protocol.OutcomeInstalled {
			installed++
			for _, u := range w.Updates.Current().Updates {
				if u.ID == p.ID {
					t.Errorf("%s nach der Installation noch offen", u.ID)
				}
			}
		}
	}
	if installed == 0 || len(w.Updates.Current().Updates) != 9-installed {
		t.Errorf("%d installiert, Stand %+v", installed, w.Updates.Current().Updates)
	}
}
