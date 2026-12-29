package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/agent/arp"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

type fakeRemover struct {
	d   protocol.SoftwareRemoveData
	err error
}

func (f fakeRemover) Remove(_ context.Context, entry string) (protocol.SoftwareRemoveData, error) {
	f.d.Entry = entry
	return f.d, f.err
}

// E40: Nur ein verschwundener Eintrag ist ein Erfolg; nach jedem Versuch
// meldet der Agent ein neues Inventar, nach einer Ablehnung nicht.
func TestSoftwareRemove(t *testing.T) {
	const entry = `ARP\Machine\X64\Tool`
	named := protocol.SoftwareRemoveData{Name: "Tool", Version: "1"}
	with := func(f func(*protocol.SoftwareRemoveData)) protocol.SoftwareRemoveData { d := named; f(&d); return d }
	for name, c := range map[string]struct {
		r       fakeRemover
		status  protocol.AckStatus
		code    string
		detail  string
		refresh int
	}{
		"entfernt":  {fakeRemover{d: with(func(d *protocol.SoftwareRemoveData) { d.Removed = true })}, protocol.AckDone, "", "Tool entfernt", 1},
		"Neustart":  {fakeRemover{d: with(func(d *protocol.SoftwareRemoveData) { d.Removed, d.RebootRequired = true, true })}, protocol.AckDone, "", "Neustart", 1},
		"war weg":   {fakeRemover{d: protocol.SoftwareRemoveData{Removed: true}}, protocol.AckDone, "", "schon entfernt", 1},
		"noch da":   {fakeRemover{d: with(func(d *protocol.SoftwareRemoveData) { d.ExitCode = 7 })}, protocol.AckFailed, protocol.ErrCodeStillThere, "Code 7", 1},
		"Zeitlimit": {fakeRemover{d: named, err: arp.ErrTimeout}, protocol.AckFailed, protocol.ErrCodeTimeout, "Zeitlimit", 1},
		"gesperrt": {fakeRemover{d: with(func(d *protocol.SoftwareRemoveData) { d.Reason = protocol.RemovalAgent }), err: &arp.ErrNotRemovable{Reason: protocol.RemovalAgent}},
			protocol.AckFailed, protocol.ErrCodeNotRemovable, "nicht selbst", 0},
		"Startfehler": {fakeRemover{d: named, err: errors.New("Zugriff verweigert")}, protocol.AckFailed, "internal", "Zugriff verweigert", 1},
	} {
		s := &scripts{t: t, inventory: testdata(t, "inventory.json")}
		w, _ := newWinget(t, s)
		w.Remover = c.r
		d := New()
		w.Register(d)
		cmd, p := command(t, protocol.CmdSoftwareRemove, protocol.SoftwareRemoveParams{Entry: entry})
		out := d.Execute(context.Background(), cmd, p)
		var data protocol.SoftwareRemoveData
		if err := json.Unmarshal(out.Data, &data); err != nil || data.Entry != entry || data.Reason != c.r.d.Reason {
			t.Errorf("%s: Daten %s %v", name, out.Data, err)
		}
		if out.Status != c.status || out.Error != c.code || !strings.Contains(out.Detail, c.detail) || len(s.calls) != c.refresh {
			t.Errorf("%s: %+v, Aufrufe %v", name, out, s.calls)
		}
	}
}
