package defender

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeScripts spielt defender.ps1 nach: Stand mit Alter der Definitionen,
// Update setzt sie auf jetzt, sofern updateHR 0 ist.
type fakeScripts struct {
	mu       sync.Mutex
	now      func() time.Time
	mode     string
	sigAt    time.Time
	noSig    bool // keine Definitionen: Defender nennt keinen Zeitpunkt
	updateHR int64
	fail     error
	down     bool // antwortet nicht
	downUpd  bool // antwortet nach einem Update nicht
	missing  bool // kein Defender
	calls    []string
}

func (f *fakeScripts) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if script != ps.Defender {
		return runner.Result{}, errors.New("falsches Skript " + script)
	}
	action := params.(map[string]string)["action"]
	f.calls = append(f.calls, action)
	if f.fail != nil {
		return runner.Result{Stderr: "kaputt"}, f.fail
	}
	out := map[string]any{}
	if action == "update" {
		out["update"] = map[string]any{"hresult": f.updateHR, "message": "keine Verbindung\r\nzum Server"}
		if f.updateHR == 0 {
			f.sigAt, f.noSig = f.now(), false
		}
	}
	version, updated := "1.467."+f.sigAt.Format("02150405")+".0", f.sigAt.Format(time.RFC3339Nano)
	if f.noSig {
		version, updated = "0.0.0.0", ""
	}
	out["status"] = map[string]any{"present": true, "mode": f.mode, "antivirus_enabled": true, "realtime": true,
		"signature_version": version, "signature_updated": updated, "product_version": "4.18.26100.4"}
	if silent := f.down || f.downUpd && action == "update"; silent || f.missing {
		out["status"] = map[string]any{"present": false, "unreadable": silent}
	}
	b, _ := json.Marshal(out)
	return runner.Result{Data: b}, nil
}

func (f *fakeScripts) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

type rig struct {
	now time.Time
	sc  *fakeScripts
	e   *Engine
	dir string
}

func newRig(t *testing.T, sigAge time.Duration) *rig {
	r := &rig{now: time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC), dir: t.TempDir()}
	r.sc = &fakeScripts{now: func() time.Time { return r.now }, mode: "Normal", sigAt: r.now.Add(-sigAge)}
	r.e = New(r.sc, filepath.Join(r.dir, "defender.json"), quiet)
	r.e.Now = func() time.Time { return r.now }
	return r
}

func calls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("Aufrufe %v, erwartet %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("Aufrufe %v, erwartet %v", got, want)
		}
	}
}

func TestPeriodicFreshDefinitions(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	ctx := context.Background()
	if r.e.Current() != nil {
		t.Fatal("Stand vor der ersten Prüfung")
	}
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	cur := r.e.Current()
	if cur == nil || !cur.Active() || !cur.CheckedAt.Equal(r.now) || cur.SignatureAge(r.now) != 2*time.Hour {
		t.Fatalf("Stand %+v", cur)
	}
	// In derselben Stunde nicht noch einmal.
	r.now = r.now.Add(59 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take())
	// Defender hat sich inzwischen selbst aktualisiert: nur prüfen.
	r.now = r.now.Add(time.Minute)
	r.sc.sigAt = r.now.Add(-3 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")

	// Nach einem Neustart des Dienstes gilt der gespeicherte Stand.
	again := New(r.sc, r.e.Path, quiet)
	if c := again.Current(); c == nil || !c.CheckedAt.Equal(r.now) {
		t.Fatalf("gespeicherter Stand %+v", c)
	}
}

func TestPeriodicUpdatesOldDefinitions(t *testing.T) {
	r := newRig(t, 30*time.Hour)
	r.e.Periodic(context.Background())
	calls(t, r.sc.take(), "status", "status", "update")
	cur := r.e.Current()
	if cur.SignatureAge(r.now) != 0 || !cur.UpdateTriedAt.Equal(r.now) || cur.UpdateError != "" {
		t.Fatalf("nach Update %+v", cur)
	}
}

// Ohne Definitionen nennt Defender keinen Zeitpunkt; das gilt als veraltet.
func TestPeriodicUpdatesMissingDefinitions(t *testing.T) {
	r := newRig(t, 0)
	r.sc.noSig = true
	r.e.Periodic(context.Background())
	calls(t, r.sc.take(), "status", "status", "update")
	cur := r.e.Current()
	if cur.SignatureUpdated.IsZero() || cur.SignatureAge(r.now) != 0 || !cur.UpdateTriedAt.Equal(r.now) || cur.UpdateError != "" {
		t.Fatalf("nach Update %+v", cur)
	}
}

// Ohne Verbindung scheitert das Update; der nächste automatische Versuch
// kommt frühestens nach 24 Stunden, obwohl jede Stunde geprüft wird.
func TestPeriodicUpdateOncePerDay(t *testing.T) {
	r := newRig(t, 30*time.Hour)
	r.sc.updateHR = -2145124296 // 0x80240438
	ctx := context.Background()
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")
	cur := r.e.Current()
	if cur.UpdateError == "" || !cur.UpdateTriedAt.Equal(r.now) || cur.Validate() != nil {
		t.Fatalf("nach gescheitertem Update %+v (%v)", cur, cur.Validate())
	}
	r.now = r.now.Add(2 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	if r.e.Current().UpdateError == "" {
		t.Fatal("Fehler des letzten Versuchs vergessen")
	}
	r.now = r.now.Add(22 * time.Hour)
	r.sc.updateHR = 0
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")
	if c := r.e.Current(); c.UpdateError != "" || c.SignatureAge(r.now) != 0 {
		t.Fatalf("nach zweitem Versuch %+v", c)
	}
}

func TestPeriodicPassiveNoUpdate(t *testing.T) {
	r := newRig(t, 30*time.Hour)
	r.sc.mode = "Passive Mode"
	r.e.Periodic(context.Background())
	calls(t, r.sc.take(), "status")
	if c := r.e.Current(); c.Active() || c.Mode != "Passive Mode" {
		t.Fatalf("Stand %+v", c)
	}
}

func TestPeriodicScriptFailureRetry(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	r.sc.fail = errors.New("integrity")
	ctx := context.Background()
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	if r.e.Current() != nil {
		t.Fatal("Stand trotz Fehler")
	}
	r.now = r.now.Add(30 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take())
	r.sc.fail = nil
	r.now = r.now.Add(31 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
}

// defender.update wirkt immer, auch bei frischen Definitionen, und meldet
// den Stand vorher und nachher.
func TestUpdateCommand(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	before, after, err := r.e.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	calls(t, r.sc.take(), "status", "update")
	if before.SignatureAge(r.now) != 2*time.Hour || after.SignatureAge(r.now) != 0 || before.SignatureVersion == after.SignatureVersion {
		t.Fatalf("vorher %+v nachher %+v", before, after)
	}
	r.sc.updateHR = -2145124296
	_, after, err = r.e.Update(context.Background())
	var ue *UpdateError
	if !errors.As(err, &ue) || ue.HResult != -2145124296 || after.UpdateError == "" {
		t.Fatalf("Fehler %v, Stand %+v", err, after)
	}
}

// Mit Abstand aus der Policy aktualisiert der Agent alle so viele Stunden,
// auch frische Definitionen. Ein Update per Klick startet den Abstand neu.
func TestPeriodicInterval(t *testing.T) {
	r := newRig(t, time.Hour)
	hours := 4
	r.e.Interval = func() time.Duration { return time.Duration(hours) * time.Hour }
	ctx := context.Background()
	start := r.now
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")

	r.now = start.Add(2 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")

	r.now = start.Add(4 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")

	// Klick nach 6 Stunden: um 8 nichts, um 10 wieder.
	r.now = start.Add(6 * time.Hour)
	if _, _, err := r.e.Update(ctx); err != nil {
		t.Fatal(err)
	}
	r.sc.take()
	r.now = start.Add(8 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	r.now = start.Add(10 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")

	// Zurück auf Standard: frische Definitionen werden nur geprüft.
	hours = 0
	r.now = start.Add(20 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	r.now = start.Add(34 * time.Hour)
	r.sc.sigAt = r.now.Add(-time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
}

// Auch mit Abstand kein Update, wenn Defender nicht der aktive Virenschutz ist.
func TestPeriodicIntervalPassive(t *testing.T) {
	r := newRig(t, time.Hour)
	r.sc.mode = "Passive Mode"
	r.e.Interval = func() time.Duration { return 2 * time.Hour }
	r.e.Periodic(context.Background())
	calls(t, r.sc.take(), "status")
	r.now = r.now.Add(2 * time.Hour)
	r.e.Periodic(context.Background())
	calls(t, r.sc.take(), "status")
}

// VM-Probe A3: Das Update bricht ab, danach antwortet Defender nicht. Der
// Stand von vorher gilt weiter, und die nächste Prüfung kommt nach einer Stunde.
func TestUpdateDefenderRestarts(t *testing.T) {
	r := newRig(t, 86*time.Hour)
	r.sc.updateHR, r.sc.downUpd = 0x80131500, true
	ctx := context.Background()
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status", "status", "update")
	c := r.e.Current()
	if !c.Active() || c.SignatureAge(r.now) != 86*time.Hour || c.UpdateError == "" || !c.UpdateTriedAt.Equal(r.now) || c.Validate() != nil {
		t.Fatalf("Stand %+v", c)
	}
	r.now = r.now.Add(30 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take())
	r.now = r.now.Add(31 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
	if c := r.e.Current(); !c.Active() || !c.CheckedAt.Equal(r.now) || c.UpdateError == "" {
		t.Fatalf("nach der Wiederholung %+v", c)
	}
	// Wieder im Takt: weiter prüfen, aber kein neuer Versuch am selben Tag.
	r.now = r.now.Add(2 * time.Hour)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")
}

// Ein gelungenes Update ohne Antwort danach ist kein Fehler des Updates.
func TestUpdateSilentAfterSuccess(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	r.sc.downUpd = true
	_, after, err := r.e.Update(context.Background())
	var ue *UpdateError
	if !errors.Is(err, ErrUnreadable) || errors.As(err, &ue) || !after.Active() || after.UpdateError != "" {
		t.Fatalf("Fehler %v, Stand %+v", err, after)
	}
}

// Schweigt Defender auch eine Stunde später, etwa weil ihn jemand
// abgeschaltet hat, muss das auffallen.
func TestDefenderStaysSilent(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	ctx := context.Background()
	r.e.Periodic(ctx)
	r.sc.down = true
	r.now = r.now.Add(24 * time.Hour)
	r.e.Periodic(ctx)
	if c := r.e.Current(); !c.Active() {
		t.Fatalf("schon beim ersten Mal %+v", c)
	}
	r.now = r.now.Add(time.Hour)
	r.e.Periodic(ctx)
	if c := r.e.Current(); c.Present || !c.CheckedAt.Equal(r.now) {
		t.Fatalf("nach einer Stunde %+v", c)
	}
	// Antwortet er wieder, steht das nach der nächsten Prüfung fest.
	r.sc.down = false
	r.now = r.now.Add(time.Hour)
	r.e.Periodic(ctx)
	if c := r.e.Current(); !c.Active() {
		t.Fatalf("nach der Rückkehr %+v", c)
	}
}

// Ohne Defender steht das sofort fest. Nach einem Neustart des Agents prüft
// er einmal nach: 0.10.2 speicherte auch einen Aussetzer als „nicht vorhanden“.
func TestMissingRecheckedOnStart(t *testing.T) {
	r := newRig(t, 2*time.Hour)
	r.sc.missing = true
	ctx := context.Background()
	r.e.Periodic(ctx)
	if c := r.e.Current(); c == nil || c.Present {
		t.Fatalf("Stand %+v", c)
	}
	r.now = r.now.Add(30 * time.Minute)
	r.e.Periodic(ctx)
	calls(t, r.sc.take(), "status")

	r.sc.missing = false
	again := New(r.sc, r.e.Path, quiet)
	again.Now = r.e.Now
	again.Periodic(ctx)
	if c := again.Current(); !c.Active() {
		t.Fatalf("nach dem Neustart %+v", c)
	}
}

// Im Leerlauf fragt der Agent jede Minute. Geprüft wird stündlich, der Stand
// ist nie viel älter, und die Definitionen werden nie viel älter als 24
// Stunden. Ins Log kommt nur, was sich ändert.
func TestPeriodicStandardOverDays(t *testing.T) {
	r := newRig(t, 5*time.Hour)
	var log bytes.Buffer
	r.e.Log = slog.New(slog.NewTextHandler(&log, nil))
	status, updates := 0, 0
	for i := range 3 * 24 * 60 {
		r.e.Periodic(context.Background())
		for _, c := range r.sc.take() {
			if c == "update" {
				updates++
			} else {
				status++
			}
		}
		c := r.e.Current()
		if a := r.now.Sub(c.CheckedAt); a > time.Hour {
			t.Fatalf("Stand %v alt", a)
		}
		if a := c.SignatureAge(r.now); a > 25*time.Hour {
			t.Fatalf("Definitionen %v alt", a)
		}
		r.now = r.now.Add(time.Minute)
		if i == 30*60 { // Windows aktualisiert dazwischen selbst.
			r.sc.sigAt = r.now
		}
	}
	// Nach 19 Stunden veraltet, nach 30 von Windows erneuert, nach 54 wieder
	// veraltet.
	if updates != 2 || status < 70 || status > 80 {
		t.Fatalf("%d Updates, %d Prüfungen", updates, status)
	}
	if n := strings.Count(log.String(), "Defender geprüft"); n != 2 {
		t.Fatalf("%d Zeilen im Log, erwartet 2:\n%s", n, log.String())
	}
}

// Mit einem Abstand von 1, 3 oder 24 Stunden stimmt er auch bei stündlicher
// Prüfung über Tage.
func TestPeriodicIntervalOverDays(t *testing.T) {
	for _, hours := range []int{1, 3, 24} {
		r := newRig(t, time.Hour)
		iv := time.Duration(hours) * time.Hour
		r.e.Interval = func() time.Duration { return iv }
		var last time.Time
		for range 3 * 24 * 60 {
			r.e.Periodic(context.Background())
			if slices.Contains(r.sc.take(), "update") {
				if d := r.now.Sub(last); !last.IsZero() && (d < iv-intervalSlack || d > iv+intervalSlack) {
					t.Fatalf("Abstand %v statt %v", d, iv)
				}
				last = r.now
			}
			r.now = r.now.Add(time.Minute)
		}
		if r.now.Sub(last) > iv+intervalSlack {
			t.Fatalf("letztes Update vor %v", r.now.Sub(last))
		}
	}
}
