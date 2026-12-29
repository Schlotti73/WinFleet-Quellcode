package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestDefenderIssues(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	ok := protocol.DefenderStatus{CheckedAt: now, Present: true, Mode: "Normal", AntivirusEnabled: true, RealTime: true,
		SignatureVersion: "1.467.23.0", SignatureUpdated: now.Add(-2 * day)}
	with := func(f func(*protocol.DefenderStatus)) *protocol.DefenderStatus {
		d := ok
		f(&d)
		return &d
	}
	cases := []struct {
		name string
		d    *protocol.DefenderStatus
		kind string
		text string
	}{
		{"ohne Stand", nil, "", ""},
		{"aktuell", &ok, "", ""},
		{"genau drei Tage", with(func(d *protocol.DefenderStatus) { d.SignatureUpdated = now.Add(-3 * day) }), "", ""},
		{"fehlt", with(func(d *protocol.DefenderStatus) { d.Present = false }), "Defender aus", "nicht abfragbar"},
		{"passiv", with(func(d *protocol.DefenderStatus) { d.Mode = "Passive Mode" }), "Defender aus", "Modus Passive Mode"},
		{"Virenschutz aus", with(func(d *protocol.DefenderStatus) { d.AntivirusEnabled = false }), "Defender aus", "nicht der aktive"},
		{"Echtzeit aus", with(func(d *protocol.DefenderStatus) { d.RealTime = false }), "Defender aus", "Echtzeitschutz"},
		{"veraltet", with(func(d *protocol.DefenderStatus) { d.SignatureUpdated = now.Add(-5*day - time.Hour) }), "Defender veraltet", "Definitionen 5 Tage alt (1.467.23.0)"},
		{"Zeitpunkt unbekannt", with(func(d *protocol.DefenderStatus) {
			d.SignatureUpdated = time.Time{}
			d.SignatureVersion = "0.0.0.0"
		}), "Defender veraltet", "Zeitpunkt der Definitionen unbekannt, vermutlich fehlen sie (0.0.0.0)"},
		{"veraltet mit Fehler", with(func(d *protocol.DefenderStatus) {
			d.SignatureUpdated = now.Add(-4 * day)
			d.UpdateError = "0x80240022"
		}), "Defender veraltet", "letzter Update-Versuch: 0x80240022"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := defenderIssues(c.d, now)
			if c.kind == "" {
				if len(got) != 0 {
					t.Fatalf("unerwartet %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Kind != c.kind || !strings.Contains(got[0].Text, c.text) {
				t.Fatalf("%+v, erwartet %s mit %q", got, c.kind, c.text)
			}
		})
	}

	// Offline: kein Defender-Hinweis, der Stand ist nicht aktuell.
	stale := with(func(d *protocol.DefenderStatus) { d.SignatureUpdated = now.Add(-10 * day) })
	agents := []store.Agent{
		{ID: "on", Hostname: "ON", Status: store.StatusActive, AgentVersion: "0.8.0", LastSeen: now, EnrolledAt: now, Defender: stale},
		{ID: "off", Hostname: "OFF", Status: store.StatusActive, AgentVersion: "0.8.0", LastSeen: now.Add(-time.Hour), EnrolledAt: now, Defender: stale},
	}
	f := buildFleet(agents, nil, nil, now)
	var ids []string
	for _, i := range f.Attention {
		if i.Kind == "Defender veraltet" {
			ids = append(ids, i.ID)
			if i.Href != "/pcs/on#defender" || !i.Since.Equal(stale.SignatureUpdated) {
				t.Errorf("Hinweis %+v", i)
			}
		}
	}
	if len(ids) != 1 || ids[0] != "on" {
		t.Errorf("Hinweise für %v, erwartet nur on", ids)
	}
}

func TestDefenderPage(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	id := e.enroll("BUERO-01", "0.8.0", false)
	ctx := context.Background()

	body := e.do("GET", "/pcs/"+id, nil).Body.String()
	if !strings.Contains(body, "Noch kein Stand") || !strings.Contains(body, `action="/pcs/`+id+`/defender"`) {
		t.Errorf("Seite ohne Stand:\n%s", body)
	}

	d := protocol.DefenderStatus{CheckedAt: e.now, Present: true, Mode: "Normal", AntivirusEnabled: true, RealTime: true,
		SignatureVersion: "1.2<b>3</b>", SignatureUpdated: e.now.Add(-4 * 24 * time.Hour), ProductVersion: "4.18.25110.5",
		UpdateTriedAt: e.now.Add(-time.Hour), UpdateError: "0x80240022 <i>x</i>"}
	hb := protocol.Heartbeat{Hostname: "BUERO-01", Version: "0.8.0", Defender: &d}
	if err := e.st.Heartbeat(ctx, id, hb, "10.0.0.5", e.now); err != nil {
		t.Fatal(err)
	}
	// Ein Heartbeat ohne Stand (Agent vor E20) lässt den gespeicherten stehen.
	hb.Defender = nil
	if err := e.st.Heartbeat(ctx, id, hb, "10.0.0.5", e.now); err != nil {
		t.Fatal(err)
	}
	a, err := e.st.GetAgent(ctx, id)
	if err != nil || a.Defender == nil || a.Defender.SignatureVersion != d.SignatureVersion || !a.Defender.SignatureUpdated.Equal(d.SignatureUpdated) {
		t.Fatalf("gespeichert: %+v, %v", a.Defender, err)
	}

	body = e.do("GET", "/pcs/"+id, nil).Body.String()
	for _, want := range []string{"1.2&lt;b&gt;3&lt;/b&gt;", "0x80240022 &lt;i&gt;x&lt;/i&gt;", "aktiver Virenschutz", "4.18.25110.5", "Defender veraltet"} {
		if !strings.Contains(body, want) {
			t.Errorf("PC-Seite ohne %q", want)
		}
	}
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, "Defender veraltet") {
		t.Error("Übersicht ohne Defender-Hinweis")
	}

	// Zweimal anfordern ergibt einen Auftrag.
	w := e.do("POST", "/pcs/"+id+"/defender", url.Values{"csrf": {csrf}})
	e.do("POST", "/pcs/"+id+"/defender", url.Values{"csrf": {csrf}})
	if loc := w.Header().Get("Location"); loc != "/pcs/"+id+"?ok=defender" {
		t.Fatalf("Weiterleitung %q", loc)
	}
	jobs, _ := e.st.ListJobs(ctx, id, 5)
	n := 0
	for _, j := range jobs {
		if j.Command.Name == protocol.CmdDefenderUpdate {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d Defender-Aufträge", n)
	}
	if body := e.do("GET", "/pcs/"+id+"?ok=defender", nil).Body.String(); !strings.Contains(body, "Defender-Update angefordert") {
		t.Error("Meldung fehlt")
	}
}
