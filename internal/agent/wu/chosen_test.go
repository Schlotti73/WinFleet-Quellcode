package wu

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// stepScripts installiert, was verlangt wird, und merkt sich jeden Schritt.
type stepScripts struct {
	updates []Update
	pending bool            // Neustart steht schon vor dem Lauf aus
	hang    string          // UpdateID, deren Installation das Zeitlimit reißt
	reboot  map[string]bool // verlangt danach einen Neustart
	gone    map[string]bool // zwischen Suche und Installation verschwunden
	steps   []string        // UpdateIDs je Aufruf, mit Komma
	limits  []time.Duration
}

func (s *stepScripts) Run(_ context.Context, script string, params any, limit time.Duration) (runner.Result, error) {
	if script == ps.WUScan {
		b, _ := json.Marshal(ScanOut{ResultCode: 2, Updates: s.updates, RebootPending: s.pending})
		return runner.Result{Data: b}, nil
	}
	p := params.(map[string]any)
	if p["chosen"] != true {
		return runner.Result{}, fmt.Errorf("ohne chosen aufgerufen")
	}
	ids := p["update_ids"].([]string)
	s.steps, s.limits = append(s.steps, strings.Join(ids, ",")), append(s.limits, limit)
	out := InstallOut{RebootPending: s.pending}
	for _, id := range ids {
		if id == s.hang {
			return runner.Result{}, runner.ErrTimeout
		}
		if !s.gone[id] {
			out.Results = append(out.Results, InstallEntry{UpdateID: id, DownloadCode: 2, InstallCode: 2, RebootRequired: s.reboot[id]})
			out.RebootRequired = out.RebootRequired || s.reboot[id]
		}
	}
	b, _ := json.Marshal(out)
	return runner.Result{Data: b}, nil
}

func uid(n int) string { return fmt.Sprintf("%08d-0000-0000-0000-000000000000", n) }

func upd(n int, cat string, change ...func(*Update)) Update {
	u := Update{UpdateID: uid(n), Title: fmt.Sprintf("Update %d", n), Type: 1, DeploymentAction: 1,
		Categories: []Category{{ID: cat, Name: "x", Type: "UpdateClassification"}}}
	if cat == CatDrivers {
		u.Type, u.DeploymentAction, u.CanRequestUserInput = typeDriver, deployedOptional, true
	} else {
		u.KBs = []string{fmt.Sprintf("KB%07d", 5000000+n)}
	}
	for _, c := range change {
		c(&u)
	}
	return u
}

func input(u *Update) { u.CanRequestUserInput = true }

func chosenRig() *stepScripts {
	return &stepScripts{reboot: map[string]bool{}, gone: map[string]bool{}, updates: []Update{
		upd(1, CatUpgrades), upd(2, CatDrivers), upd(3, CatSecurity), upd(4, "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83"),
		upd(5, CatDrivers), upd(6, CatSecurity, input), upd(7, CatSecurity), upd(8, CatSecurity)}}
}

func outcomes(p *protocol.PartResult) map[string]string {
	m := map[string]string{}
	for _, r := range p.Packages {
		m[r.ID] = strings.Trim(r.Outcome+"/"+r.Reason, "/")
	}
	return m
}

func TestRunChosen(t *testing.T) {
	s := chosenRig()
	excluded := func(kb string) (bool, string) { return kb == "KB5000007" || kb == uid(5), "global" }
	var events []protocol.Progress
	// 8 ist ein normales Update, aber nicht angehakt; 9 bietet Windows nicht an.
	res := New(s, nil).RunChosen(context.Background(), []string{uid(1), uid(2), uid(3), uid(4), uid(5), uid(6), uid(7), uid(9)}, excluded,
		func(p protocol.Progress) { events = append(events, p) })
	want := []string{uid(3) + "," + uid(4), uid(2), uid(1)}
	if !slices.Equal(s.steps, want) {
		t.Fatalf("Schritte %q, erwartet %q", s.steps, want)
	}
	if !slices.Equal(s.limits, []time.Duration{3 * time.Hour, 20 * time.Minute, 6 * time.Hour}) {
		t.Errorf("Zeitlimits %v", s.limits)
	}
	got := outcomes(res.Part)
	for id, o := range map[string]string{"KB5000001": "installed", "update:00000002": "installed", "KB5000003": "installed", "KB5000004": "installed",
		"update:00000005": "excluded/global", "KB5000006": "skipped/user_input", "KB5000007": "excluded/global", "update:00000009": "skipped/gone"} {
		if got[id] != o {
			t.Errorf("%s: %q, erwartet %q", id, got[id], o)
		}
	}
	if len(got) != 8 || res.Part.Status != protocol.PartDone {
		t.Errorf("%v %+v", got, res.Part)
	}
	last := 0
	for _, ev := range events {
		if err := (protocol.Progress{CommandID: protocol.NewID(), Seq: 1, At: time.Now(), Kind: ev.Kind, Package: ev.Package, Name: ev.Name,
			Outcome: ev.Outcome, Error: ev.Error, Detail: ev.Detail, Index: ev.Index, Total: ev.Total}).Validate(); err != nil {
			t.Errorf("Meldung ungültig: %v %+v", err, ev)
		}
		if ev.Kind == protocol.ProgressPkgStart {
			if last++; ev.Index != last || ev.Total != 4 {
				t.Errorf("Index %d von %d, erwartet %d von 4", ev.Index, ev.Total, last)
			}
		}
	}
}

// Hängt ein Treiber, beginnt nichts mehr danach, auch kein Funktionsupdate.
func TestRunChosenDriverHangs(t *testing.T) {
	s := chosenRig()
	s.hang = uid(2)
	res := New(s, nil).RunChosen(context.Background(), []string{uid(1), uid(2), uid(3), uid(5)}, nil, nil)
	if want := []string{uid(3), uid(2)}; !slices.Equal(s.steps, want) {
		t.Fatalf("Schritte %q", s.steps)
	}
	got := outcomes(res.Part)
	if got["KB5000003"] != "installed" || got["update:00000002"] != "timeout" || got["update:00000005"] != "skipped/stopped" || got["KB5000001"] != "skipped/stopped" {
		t.Errorf("%v", got)
	}
	if res.Part.Status != protocol.PartFailed || len(res.AfterReboot) != 0 {
		t.Errorf("%+v", res)
	}
}

// Ein Funktionsupdate wartet, wenn vorher ein Neustart nötig wurde oder schon
// aussteht.
func TestRunChosenFeatureWaits(t *testing.T) {
	for name, prepare := range map[string]func(*stepScripts){
		"durch das Update davor": func(s *stepScripts) { s.reboot[uid(3)] = true },
		"stand schon aus":        func(s *stepScripts) { s.pending = true },
	} {
		s := chosenRig()
		prepare(s)
		res := New(s, nil).RunChosen(context.Background(), []string{uid(1), uid(3)}, nil, nil)
		if !slices.Equal(s.steps, []string{uid(3)}) || !slices.Equal(res.AfterReboot, []string{uid(1)}) || !res.RebootPending ||
			outcomes(res.Part)["KB5000001"] != "skipped/reboot_first" || res.Part.Status != protocol.PartDone {
			t.Errorf("%s: %q %+v", name, s.steps, res)
		}
	}
}

func TestRunChosenGoneBeforeInstall(t *testing.T) {
	s := chosenRig()
	s.gone[uid(5)] = true
	res := New(s, nil).RunChosen(context.Background(), []string{uid(5)}, nil, nil)
	if outcomes(res.Part)["update:00000005"] != "skipped/gone" || res.Part.Status != protocol.PartDone {
		t.Errorf("%+v", res.Part)
	}
}
