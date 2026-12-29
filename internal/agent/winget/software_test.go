package winget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// step ist ein erwarteter Skriptaufruf mit Antwort.
type step struct {
	script  string
	version string // erwartete Version bei install.ps1
	answer  any    // Wert für JSON oder error
	cancel  bool   // Kontext nach diesem Aufruf abbrechen
}

type seqScripts struct {
	t      *testing.T
	steps  []step
	n      int
	clock  *fakeClock
	cancel context.CancelFunc
	seen   []string
	onCall func(script string)
}

func (f *seqScripts) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	f.t.Helper()
	if f.onCall != nil {
		f.onCall(script)
	}
	if f.n >= len(f.steps) {
		f.t.Fatalf("Aufruf %d (%s) nicht vorgesehen", f.n+1, script)
	}
	s := f.steps[f.n]
	f.n++
	f.seen = append(f.seen, script)
	if s.script != script {
		f.t.Fatalf("Aufruf %d: Skript %s, erwartet %s", f.n, script, s.script)
	}
	p := params.(map[string]any)
	if script == ps.Install && p["version"] != s.version {
		f.t.Errorf("Aufruf %d: Version %v, erwartet %q", f.n, p["version"], s.version)
	}
	f.clock.now = f.clock.now.Add(10 * time.Second)
	if s.cancel && f.cancel != nil {
		f.cancel()
	}
	if err, ok := s.answer.(error); ok {
		return runner.Result{Stderr: "letzte Meldung"}, err
	}
	b, err := json.Marshal(s.answer)
	if err != nil {
		f.t.Fatal(err)
	}
	return runner.Result{Data: b}, nil
}

func (f *seqScripts) done() {
	f.t.Helper()
	if f.n != len(f.steps) {
		f.t.Errorf("%d von %d Aufrufen gemacht: %v", f.n, len(f.steps), f.seen)
	}
}

func seqEngine(t *testing.T, steps ...step) (*Engine, *seqScripts) {
	clock := &fakeClock{now: time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)}
	fs := &seqScripts{t: t, steps: steps, clock: clock}
	e := New(fs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Now, e.Sleep = clock.Now, clock.Sleep
	return e, fs
}

func pkgJSON(version string) map[string]any {
	return map[string]any{"id": "Igor.Seven", "name": "Seven Zip", "source": "winget", "installed_version": version,
		"available_version": nil, "update_available": false, "installer_type": "msi"}
}

func result(status string, code uint32, reboot bool) map[string]any {
	return map[string]any{"status": status, "installer_error_code": code, "reboot_required": reboot, "extended_hresult": 0, "extended_message": ""}
}

// Antworten von install.ps1 und uninstall.ps1.
var (
	instNotYet   = map[string]any{"matches": 0, "attempted": true, "install": result("Ok", 0, false), "after_matches": 1, "after": pkgJSON("26.05.00.0")}
	instFail     = map[string]any{"matches": 0, "attempted": true, "install": result("InstallError", 1603, false), "after_matches": 0}
	instDownload = map[string]any{"matches": 0, "attempted": true, "install": result("DownloadError", 0, false), "after_matches": 0}
	instNoInst   = map[string]any{"matches": 0, "attempted": true, "install": result("NoApplicableInstallers", 0, false), "after_matches": 0}
	instFalseOk  = map[string]any{"matches": 0, "attempted": true, "install": result("Ok", 0, false), "after_matches": 0}
	instReboot   = map[string]any{"matches": 0, "attempted": true, "install": result("Ok", 0, true), "after_matches": 0}
	instThere    = map[string]any{"matches": 1, "before": pkgJSON("25.01"), "attempted": false, "after_matches": 0}
	unOk         = map[string]any{"matches": 1, "before": pkgJSON("25.01"), "attempted": true, "install": result("Ok", 0, false), "after_matches": 0}
	unFail       = map[string]any{"matches": 1, "before": pkgJSON("25.01"), "attempted": true, "install": result("UninstallError", 1618, false), "after_matches": 1, "after": pkgJSON("25.01")}
	unGone       = map[string]any{"matches": 0, "attempted": false, "after_matches": 0}
	unARP        = map[string]any{"matches": 1, "before": map[string]any{"id": "Igor.Seven", "source": "", "installed_version": "25.01"}, "attempted": false}
	unTwo        = map[string]any{"matches": 2, "attempted": false}
)

func versions(installed string, available ...string) map[string]any {
	return map[string]any{"matches": 1, "before": pkgJSON(installed), "found": 1, "available": available}
}

func TestParseSearch(t *testing.T) {
	var hits []map[string]any
	hits = append(hits, map[string]any{"id": "Notepad++.Notepad++", "name": "Notepad++", "version": "8.8"},
		map[string]any{"id": "notepad++.notepad++", "name": "doppelt"},
		map[string]any{"id": "bad id; rm", "name": "kaputt"},
		map[string]any{"id": nil, "name": "ohne ID"},
		map[string]any{"id": "Contoso.Ü", "name": "Umlaut in der ID"},
		map[string]any{"id": "Contoso.Tool", "name": "Werkzeug\u0007 mit Steuerzeichen " + strings.Repeat("x", 300), "version": nil})
	for i := 0; i < 60; i++ {
		hits = append(hits, map[string]any{"id": fmt.Sprintf("Vendor.P%02d", i), "name": "P"})
	}
	b, _ := json.Marshal(map[string]any{"hits": hits})
	d, err := ParseSearch("note", b)
	if err != nil {
		t.Fatal(err)
	}
	if d.Query != "note" || len(d.Hits) != protocol.MaxSearchHits || !d.Truncated {
		t.Fatalf("%d Treffer, truncated %v", len(d.Hits), d.Truncated)
	}
	if d.Hits[0].ID != "Notepad++.Notepad++" || d.Hits[0].Version != "8.8" || d.Hits[1].ID != "Contoso.Tool" {
		t.Errorf("Treffer: %+v %+v", d.Hits[0], d.Hits[1])
	}
	if n := len([]rune(d.Hits[1].Name)); n > 200 || strings.ContainsRune(d.Hits[1].Name, '\u0007') {
		t.Errorf("Name nicht bereinigt: %d Zeichen", n)
	}
	if _, err := ParseSearch("x", []byte("{kaputt")); err == nil {
		t.Error("kaputte Ausgabe angenommen")
	}
	e, _ := seqEngine(t)
	if _, err := e.Search(context.Background(), "a;b"); err == nil {
		t.Error("unzulässiger Suchbegriff angenommen")
	}
}

func TestInstall(t *testing.T) {
	cases := []struct {
		name     string
		steps    []any
		outcome  string
		errCode  string
		attempts int
	}{
		{"installiert", []any{instNotYet}, protocol.OutcomeInstalled, "", 1},
		{"schon installiert", []any{instThere}, protocol.OutcomeAlreadyInstalled, "", 0},
		{"fehler, dann erfolg", []any{instDownload, instNotYet}, protocol.OutcomeInstalled, "", 2},
		{"fehler, dann doch installiert", []any{instFail, instThere}, protocol.OutcomeInstalled, "", 1},
		{"dreimal fehler", []any{instFail, instFail, instFail}, protocol.OutcomeFailed, "install_error", 3},
		{"dauerhaft", []any{instNoInst}, protocol.OutcomeFailed, "no_applicable_installers", 1},
		{"falscher erfolg", []any{instFalseOk, instFalseOk, instFalseOk}, protocol.OutcomeFailed, protocol.ErrCodeNotInstalledYet, 3},
		{"erst nach neustart sichtbar", []any{instReboot}, protocol.OutcomeRebootRequired, "", 1},
		{"zeitlimit", []any{runner.ErrTimeout}, protocol.OutcomeTimeout, protocol.ErrCodeTimeout, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var steps []step
			for _, a := range c.steps {
				steps = append(steps, step{script: ps.Install, answer: a})
			}
			e, fs := seqEngine(t, steps...)
			r := e.Install(context.Background(), "Igor.Seven", "")
			if r.Outcome != c.outcome || r.Error != c.errCode || r.Attempts != c.attempts {
				t.Errorf("Ergebnis %s/%s nach %d Versuchen, erwartet %s/%s nach %d (%s)", r.Outcome, r.Error, r.Attempts,
					c.outcome, c.errCode, c.attempts, r.Detail)
			}
			fs.done()
		})
	}
	e, fs := seqEngine(t)
	if r := e.Install(context.Background(), "Igor.Seven", "1 2"); r.Error != protocol.ErrCodeInvalidParams {
		t.Errorf("Version mit Leerzeichen angenommen: %+v", r)
	}
	fs.done()
}

func TestUninstall(t *testing.T) {
	cases := []struct {
		name     string
		steps    []any
		outcome  string
		errCode  string
		attempts int
	}{
		{"entfernt", []any{unOk}, protocol.OutcomeUninstalled, "", 1},
		{"nicht installiert", []any{unGone}, protocol.OutcomeNotInstalled, "", 0},
		{"nicht aus winget", []any{unARP}, protocol.OutcomeNotWinget, "", 0},
		{"mehrdeutig", []any{unTwo}, protocol.OutcomeAmbiguous, "", 0},
		{"fehler, dann weg", []any{unFail, unGone}, protocol.OutcomeUninstalled, "", 1},
		{"dreimal fehler", []any{unFail, unFail, unFail}, protocol.OutcomeFailed, "uninstall_error", 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var steps []step
			for _, a := range c.steps {
				steps = append(steps, step{script: ps.Uninstall, answer: a})
			}
			e, fs := seqEngine(t, steps...)
			r := e.Uninstall(context.Background(), "Igor.Seven")
			if r.Outcome != c.outcome || r.Error != c.errCode || r.Attempts != c.attempts {
				t.Errorf("Ergebnis %s/%s nach %d Versuchen, erwartet %s/%s nach %d (%s)", r.Outcome, r.Error, r.Attempts,
					c.outcome, c.errCode, c.attempts, r.Detail)
			}
			fs.done()
		})
	}
}

func TestPlanReinstall(t *testing.T) {
	cases := []struct {
		installed       string
		available       []string
		target, restore string
		note, fail      bool
	}{
		{"25.01.00.0", []string{"26.05", "25.01", "24.09"}, "26.05", "25.01", false, false},
		{"26.05.00.0", []string{"26.05", "25.01"}, "26.05", "26.05", false, false},
		{"23.01", []string{"26.05", "25.01"}, "26.05", "26.05", true, false},
		{"ad 9.8.0", []string{"9.9.0", "ad 9.8.0"}, "9.9.0", "9.9.0", true, false},
		{"1.0", nil, "", "", false, true},
		{"1.0", []string{"> 2.0", "1.0"}, "", "", false, true},
	}
	for _, c := range cases {
		target, restore, note, err := planReinstall(c.installed, c.available)
		if (err != nil) != c.fail || target != c.target || restore != c.restore || (note != "") != c.note {
			t.Errorf("planReinstall(%q, %v) = %q, %q, %q, %v", c.installed, c.available, target, restore, note, err)
		}
	}
}

func TestReinstall(t *testing.T) {
	v := versions("25.01.00.0", "26.05", "25.01")
	fail3 := func(version string) []step {
		return []step{{script: ps.Install, version: version, answer: instFail}, {script: ps.Install, version: version, answer: instFail},
			{script: ps.Install, version: version, answer: instFail}}
	}
	cat := func(parts ...[]step) []step {
		var out []step
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	cases := []struct {
		name    string
		steps   []step
		outcome string
		errCode string
		step    string
		restore string
	}{
		{"gelungen", []step{{script: ps.Versions, answer: v}, {script: ps.Uninstall, answer: unOk},
			{script: ps.Install, version: "26.05", answer: instNotYet}}, protocol.OutcomeReinstalled, "", protocol.StepInstall, "25.01"},
		{"alte version wiederhergestellt", cat([]step{{script: ps.Versions, answer: v}, {script: ps.Uninstall, answer: unOk}},
			fail3("26.05"), []step{{script: ps.Install, version: "25.01", answer: instNotYet}}),
			protocol.OutcomeRestored, "install_error", protocol.StepRestore, "25.01"},
		{"programm fehlt", cat([]step{{script: ps.Versions, answer: v}, {script: ps.Uninstall, answer: unOk}},
			fail3("26.05"), fail3("25.01")), protocol.OutcomeMissingAfterFailure, "install_error", protocol.StepRestore, "25.01"},
		{"alte version nicht mehr da, zweiter anlauf gelingt", cat([]step{{script: ps.Versions, answer: versions("23.01", "26.05")},
			{script: ps.Uninstall, answer: unOk}}, fail3("26.05"), []step{{script: ps.Install, version: "26.05", answer: instNotYet}}),
			protocol.OutcomeReinstalled, "", protocol.StepRestore, "26.05"},
		{"entfernen scheitert, nichts verloren", cat([]step{{script: ps.Versions, answer: v}},
			[]step{{script: ps.Uninstall, answer: unFail}, {script: ps.Uninstall, answer: unFail}, {script: ps.Uninstall, answer: unFail}}),
			protocol.OutcomeFailed, "uninstall_error", protocol.StepUninstall, "25.01"},
		{"kein rückweg, nicht begonnen", []step{{script: ps.Versions, answer: versions("25.01")}},
			protocol.OutcomeFailed, protocol.ErrCodeNoRestoreVersion, protocol.StepCheck, ""},
		{"nicht in der quelle", []step{{script: ps.Versions, answer: map[string]any{"matches": 1, "before": pkgJSON("1"), "found": 0}}},
			protocol.OutcomeFailed, protocol.ErrCodeNotFound, protocol.StepCheck, ""},
		{"nicht installiert", []step{{script: ps.Versions, answer: map[string]any{"matches": 0, "found": 1, "available": []string{"1"}}}},
			protocol.OutcomeNotInstalled, "", protocol.StepCheck, ""},
		{"msix", []step{{script: ps.Versions, answer: map[string]any{"matches": 1, "before": map[string]any{"source": "winget",
			"installed_version": "1", "installer_type": "msix"}, "found": 1, "available": []string{"2"}}}},
			protocol.OutcomeNotUpdatable, "", protocol.StepCheck, ""},
		{"skriptfehler vorab", []step{{script: ps.Versions, answer: &runner.ScriptError{Message: "kaputt"}}},
			protocol.OutcomeFailed, protocol.ErrCodeScript, protocol.StepCheck, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, fs := seqEngine(t, c.steps...)
			e.Journal = &Journal{Path: filepath.Join(t.TempDir(), "reinstall.json")}
			var steps []string
			fs.onCall = func(script string) {
				if script == ps.Uninstall || script == ps.Install {
					st, err := e.Journal.Load()
					if err != nil || st == nil {
						t.Fatalf("kein gespeicherter Stand vor %s: %v", script, err)
					}
					if st.CommandID != "c1" || st.Package != "Igor.Seven" {
						t.Errorf("Stand: %+v", st)
					}
					if len(steps) == 0 || steps[len(steps)-1] != st.Step {
						steps = append(steps, st.Step)
					}
				}
			}
			r := e.Reinstall(WithCommand(context.Background(), "c1"), "Igor.Seven", "")
			if r.Outcome != c.outcome || r.Error != c.errCode || r.Step != c.step || r.RestoreVersion != c.restore {
				t.Errorf("Ergebnis %s/%s im Schritt %s, Rückweg %q; erwartet %s/%s im Schritt %s, Rückweg %q (%s)",
					r.Outcome, r.Error, r.Step, r.RestoreVersion, c.outcome, c.errCode, c.step, c.restore, r.Detail)
			}
			if r.Name != "Seven Zip" && c.step != protocol.StepCheck {
				t.Errorf("Name %q", r.Name)
			}
			if st, _ := e.Journal.Load(); st != nil {
				t.Errorf("Stand nach dem Ende nicht gelöscht: %+v", st)
			}
			if c.outcome == protocol.OutcomeMissingAfterFailure && !strings.Contains(r.Detail, "fehlt") {
				t.Errorf("Detail sagt nicht deutlich, dass das Programm fehlt: %s", r.Detail)
			}
			if !(protocol.PackageResult{Outcome: c.outcome}).Failed() != (c.outcome == protocol.OutcomeReinstalled) && c.step != protocol.StepCheck {
				t.Errorf("Failed() passt nicht zu %s", c.outcome)
			}
			fs.done()
		})
	}
}

func TestReinstallExcluded(t *testing.T) {
	e, fs := seqEngine(t)
	e.Excluded = func(id string) (bool, string) { return id == "Igor.Seven", "global: Test" }
	r := e.Reinstall(context.Background(), "Igor.Seven", "")
	if r.Outcome != protocol.OutcomeExcluded || r.Reason != "global: Test" {
		t.Errorf("Ausnahme nicht beachtet: %+v", r)
	}
	fs.done()
}

func TestReinstallInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(WithCommand(context.Background(), "c2"))
	defer cancel()
	e, fs := seqEngine(t, step{script: ps.Versions, answer: versions("25.01", "26.05", "25.01")}, step{script: ps.Uninstall, answer: unOk},
		step{script: ps.Install, version: "26.05", answer: errors.New("beendet"), cancel: true})
	fs.cancel = cancel
	e.Journal = &Journal{Path: filepath.Join(t.TempDir(), "reinstall.json")}
	r := e.Reinstall(ctx, "Igor.Seven", "")
	if r.Outcome != protocol.OutcomeUnclear || r.Error != protocol.ErrCodeInterrupted || r.Step != protocol.StepInstall {
		t.Errorf("Ergebnis %+v", r)
	}
	st, err := e.Journal.Load()
	if err != nil || st == nil || st.Step != protocol.StepInstall || st.CommandID != "c2" || st.Restore != "25.01" {
		t.Errorf("Stand muss für den nächsten Start liegen bleiben: %+v, %v", st, err)
	}
	fs.done()
}

func TestUpgradeAllAutoReinstall(t *testing.T) {
	inv := protocol.Inventory{Packages: []protocol.InventoryPackage{{ID: "Igor.Seven", Name: "Seven Zip", Source: "winget",
		InstalledVersion: "25.01", AvailableVersion: "26.05", UpdateAvailable: true}}}
	noInst := map[string]any{"matches": 1, "before": map[string]any{"name": "Seven Zip", "source": "winget", "installed_version": "25.01",
		"update_available": true}, "attempted": true, "install": result("NoApplicableInstallers", 0, false), "after_matches": 1,
		"after": map[string]any{"source": "winget", "installed_version": "25.01", "update_available": true}}

	t.Run("freigegeben", func(t *testing.T) {
		e, fs := seqEngine(t, step{script: ps.Upgrade, answer: noInst}, step{script: ps.Versions, answer: versions("25.01", "26.05", "25.01")},
			step{script: ps.Uninstall, answer: unOk}, step{script: ps.Install, version: "26.05", answer: instNotYet})
		e.ReinstallAllowed = func(id string) bool { return id == "Igor.Seven" }
		out := e.UpgradeAll(context.Background(), inv)
		if len(out) != 1 || out[0].Outcome != protocol.OutcomeReinstalled || !strings.Contains(out[0].Detail, "automatisch Uninstall-Install") {
			t.Fatalf("Ergebnis %+v", out)
		}
		fs.done()
	})
	t.Run("nicht freigegeben", func(t *testing.T) {
		e, fs := seqEngine(t, step{script: ps.Upgrade, answer: noInst})
		e.ReinstallAllowed = func(string) bool { return false }
		out := e.UpgradeAll(context.Background(), inv)
		if len(out) != 1 || out[0].Outcome != protocol.OutcomeFailed {
			t.Fatalf("Ergebnis %+v", out)
		}
		fs.done()
	})
	t.Run("zeitlimit löst nichts aus", func(t *testing.T) {
		e, fs := seqEngine(t, step{script: ps.Upgrade, answer: runner.ErrTimeout})
		e.ReinstallAllowed = func(string) bool { return true }
		out := e.UpgradeAll(context.Background(), inv)
		if len(out) != 1 || out[0].Outcome != protocol.OutcomeTimeout {
			t.Fatalf("Ergebnis %+v", out)
		}
		fs.done()
	})
}
