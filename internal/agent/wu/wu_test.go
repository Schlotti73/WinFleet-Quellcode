package wu

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scan(t *testing.T) ScanOut {
	var s ScanOut
	if err := json.Unmarshal(load(t, "scan.json"), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

var excludeKB5070001 = func(kb string) (bool, string) {
	if kb == "KB5070001" {
		return true, "PC: Druckerproblem"
	}
	return false, ""
}

func TestFilter(t *testing.T) {
	got := map[string]Decision{}
	for _, d := range Filter(scan(t).Updates, excludeKB5070001) {
		got[d.Update.ID()] = d
	}
	install := []string{}
	for id, d := range got {
		if d.Install {
			install = append(install, id)
		}
	}
	slices.Sort(install)
	// Erlaubt: Update Rollup (MSRT), Sicherheitsupdate (.NET, Großschreibung
	// der CategoryID), kumulatives Sicherheitsupdate.
	if want := []string{"KB5070002", "KB5127694", "KB890830"}; !slices.Equal(install, want) {
		t.Errorf("installiert %v, erwartet %v", install, want)
	}
	for id, reason := range map[string]string{
		"KB2267602": ReasonCategory, // Defender-Definitionen
		"KB5054156": ReasonUpgrade,  // Funktionsupdate, auch wenn zusätzlich als Security markiert
		"KB5070100": ReasonCategory, // Vorschau in "Updates"
		"KB5070003": ReasonUserInput,
	} {
		if d := got[id]; d.Install || d.Result.Outcome != protocol.OutcomeSkipped || d.Result.Reason != reason {
			t.Errorf("%s: %+v, erwartet skipped/%s", id, d.Result, reason)
		}
	}
	if d := got["update:55555555"]; d.Install || d.Result.Reason != ReasonDriver {
		t.Errorf("Treiber: %+v", d)
	}
	if d := got["KB5070001"]; d.Install || d.Result.Outcome != protocol.OutcomeExcluded || d.Result.Reason != "PC: Druckerproblem" {
		t.Errorf("Ausnahme: %+v", d)
	}
}

// Unveränderte Ausgabe von wu-scan.ps1 auf einem Entwicklungsrechner
// (2026-12-16). Beide Updates liegen außerhalb von E14 und müssen über die
// Kategorie abgelehnt werden: ein Service Pack, das zusätzlich optional ist,
// und das Defender-Plattformupdate, das Windows als "Definition Updates"
// einordnet.
func TestFilterRealScan(t *testing.T) {
	var s ScanOut
	if err := json.Unmarshal(load(t, "scan-real.json"), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Updates) != 2 {
		t.Fatalf("%d Updates in scan-real.json, erwartet 2", len(s.Updates))
	}
	got := []string{}
	for _, d := range Filter(s.Updates, nil) {
		if d.Install || d.Result.Outcome != protocol.OutcomeSkipped || d.Result.Reason != ReasonCategory {
			t.Errorf("%s: install=%v %+v, erwartet skipped/%s", d.Update.ID(), d.Install, d.Result, ReasonCategory)
		}
		got = append(got, d.Result.ID)
	}
	if want := []string{"KB5003279", "KB4052623"}; !slices.Equal(got, want) {
		t.Errorf("IDs %v, erwartet %v", got, want)
	}
}

type fakeScripts struct {
	scan, install []byte
	scanErr       error
	gotIDs        []string
}

func (f *fakeScripts) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	switch script {
	case ps.WUScan:
		return runner.Result{Data: f.scan}, f.scanErr
	case ps.WUInstall:
		f.gotIDs = params.(map[string]any)["update_ids"].([]string)
		return runner.Result{Data: f.install}, nil
	}
	return runner.Result{}, errors.New("unbekanntes Skript")
}

func TestRun(t *testing.T) {
	f := &fakeScripts{scan: load(t, "scan.json"), install: load(t, "install.json")}
	e := New(f, nil)
	var events []protocol.Progress
	res := e.Run(context.Background(), excludeKB5070001, func(p protocol.Progress) { events = append(events, p) })
	slices.Sort(f.gotIDs)
	if want := []string{"11111111-1111-1111-1111-111111111111", "33333333-3333-3333-3333-333333333333", "77777777-7777-7777-7777-777777777777"}; !slices.Equal(f.gotIDs, want) {
		t.Fatalf("an die Installation: %v", f.gotIDs)
	}
	p := res.Part
	if p.Status != protocol.PartFailed || p.Error != protocol.ErrCodePackageFailed || !res.RebootPending {
		t.Errorf("Teil: %+v pending=%v", p, res.RebootPending)
	}
	byID := map[string]protocol.PackageResult{}
	for _, r := range p.Packages {
		byID[r.ID] = r
	}
	if r := byID["KB5070002"]; r.Outcome != protocol.OutcomeInstalled || !r.RebootRequired {
		t.Errorf("CU: %+v", r)
	}
	if r := byID["KB5127694"]; r.Outcome != protocol.OutcomeFailed || r.Error != "install_failed" || r.HResult != -2145124329 {
		t.Errorf(".NET: %+v", r)
	}
	if len(p.Packages) != 9 {
		t.Errorf("%d Einträge, erwartet 9", len(p.Packages))
	}
	starts, dones := 0, 0
	for _, ev := range events {
		if err := (protocol.Progress{CommandID: protocol.NewID(), Seq: 1, At: time.Now(), Kind: ev.Kind, Package: ev.Package, Name: ev.Name,
			Outcome: ev.Outcome, Error: ev.Error, Detail: ev.Detail, Index: ev.Index, Total: ev.Total}).Validate(); err != nil {
			t.Errorf("Meldung ungültig: %v %+v", err, ev)
		}
		switch ev.Kind {
		case protocol.ProgressPkgStart:
			starts++
			if ev.Total != 3 || ev.Index != starts {
				t.Errorf("pkg_start %d: Index %d von %d", starts, ev.Index, ev.Total)
			}
		case protocol.ProgressPkgDone:
			dones++
			if ev.Total != 3 || ev.Index < 1 {
				t.Errorf("pkg_done: Index %d von %d", ev.Index, ev.Total)
			}
		}
	}
	if starts != 3 || dones == 0 {
		t.Errorf("%d pkg_start, %d pkg_done", starts, dones)
	}
	t.Log(p.Detail)
}

func TestRunNothingToDo(t *testing.T) {
	f := &fakeScripts{scan: []byte(`{"result_code":2,"hresult":0,"updates":[],"reboot_pending":true}`)}
	res := New(f, nil).Run(context.Background(), nil, nil)
	if res.Part.Status != protocol.PartDone || f.gotIDs != nil || !res.RebootPending || res.Part.Detail != "keine Updates verfügbar" {
		t.Errorf("%+v", res)
	}
}

func TestRunSearchFails(t *testing.T) {
	f := &fakeScripts{scan: []byte(`{"result_code":4,"hresult":-2145107924,"updates":[],"reboot_pending":false}`)}
	res := New(f, nil).Run(context.Background(), nil, nil)
	if res.Part.Status != protocol.PartFailed || res.Part.Error != "search_failed" || res.Part.Detail != "Suche gescheitert, HRESULT 0x8024402C" {
		t.Errorf("%+v", res.Part)
	}
	f = &fakeScripts{scanErr: runner.ErrIntegrity}
	if res := New(f, nil).Run(context.Background(), nil, nil); res.Part.Error != protocol.ErrCodeIntegrity {
		t.Errorf("Manipulation: %+v", res.Part)
	}
}
