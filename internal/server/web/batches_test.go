package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func testJob(agent string, name protocol.Name, params any, at time.Time, status string) store.Job {
	b, _ := json.Marshal(params)
	return store.Job{AgentID: agent, Status: status, CreatedBy: "martin",
		Command: protocol.Command{Name: name, Params: b, IssuedAt: at, ExpiresAt: at.Add(time.Hour)}}
}

func TestGroupBatches(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	up := func(v string) protocol.AgentUpdateParams { return protocol.AgentUpdateParams{Version: v} }
	jobs := []store.Job{
		testJob("a", protocol.CmdAgentUpdate, up("0.9.1"), t0, "done"),
		testJob("b", protocol.CmdAgentUpdate, up("0.9.1"), t0.Add(time.Second), "accepted"),
		testJob("c", protocol.CmdAgentUpdate, up("0.9.1"), t0.Add(2*time.Second), "pending"),
		testJob("b", protocol.CmdAgentUpdate, up("0.9.2"), t0.Add(3*time.Second), "done"), // andere Version
		testJob("a", protocol.CmdDefenderUpdate, nil, t0.Add(4*time.Second), "pending"),
		testJob("a", protocol.CmdDefenderUpdate, nil, t0.Add(10*time.Minute), "pending"), // nach der Pause
	}
	jobs[4].Command.ExpiresAt = t0.Add(5 * time.Minute)
	names := map[string]string{"a": "PC-A", "b": "PC-B", "c": "PC-C"}
	got := groupBatches(jobs, names, t0.Add(11*time.Minute))
	if len(got) != 4 {
		t.Fatalf("%d Aktionen: %+v", len(got), got)
	}
	// Neueste zuerst; der erste Defender-Auftrag ist inzwischen verfallen,
	// der zweite noch nicht.
	d2, d1, b, a := got[0], got[1], got[2], got[3]
	if a.Label != "Agent-Update 0.9.1 auf 3 PCs" || a.Summary != "1 von 3 erledigt · 1 läuft · 1 wartet" || !a.Active {
		t.Errorf("Verteilung 0.9.1: %q %q %v", a.Label, a.Summary, a.Active)
	}
	if len(a.Segs) != 2 || a.Segs[0] != (barSeg{X: "0.00", W: "33.33", Class: "seg-ok"}) || a.Segs[1] != (barSeg{X: "33.33", W: "33.33", Class: "seg-run"}) {
		t.Errorf("Balken: %+v", a.Segs)
	}
	// PCs nach Dringlichkeit: läuft, wartet, erledigt.
	if len(a.Rows) != 3 || a.Rows[0].Host != "PC-B" || a.Rows[1].Host != "PC-C" || a.Rows[2].Host != "PC-A" || a.ID != jobs[0].Command.ID {
		t.Errorf("Zeilen: %+v", a.Rows)
	}
	if b.Label != "Agent-Update 0.9.2 · PC-B" || b.Summary != "1 von 1 erledigt" || b.Active {
		t.Errorf("Verteilung 0.9.2: %q %q %v", b.Label, b.Summary, b.Active)
	}
	if d1.Label != "Defender-Update · PC-A" || d1.Summary != "0 von 1 erledigt · 1 verfallen" || d1.Active || d1.Expired != 1 ||
		!d1.HasError || !d1.Ended.Equal(t0.Add(5*time.Minute)) || d1.Rows[0].State != "verfallen" || d1.Rows[0].Tone != "t-err" {
		t.Errorf("Defender 1: %+v", d1)
	}
	if !d2.Active || d2.Waiting != 1 || !d2.Started.Equal(t0.Add(10*time.Minute)) {
		t.Errorf("Defender 2: %+v", d2)
	}

	run := func(parts ...protocol.Part) store.Job {
		return testJob("a", protocol.CmdRunNow, protocol.RunNowParams{Parts: parts}, t0, "done")
	}
	for want, j := range map[string]store.Job{
		"Windows Update · PC-A":               run(protocol.PartWU, protocol.PartReboot),
		"Programme (winget) · PC-A":           run(protocol.PartWinget),
		"Programme und Windows Update · PC-A": run(protocol.PartWU, protocol.PartWinget),
	} {
		if got := groupBatches([]store.Job{j}, names, t0); got[0].Label != want {
			t.Errorf("Lauf: %q statt %q", got[0].Label, want)
		}
	}
}

// Übersicht und WinFleet-Updates zeigen gestartete Aktionen mit Balken und
// markieren die Abschnitte, die sich selbst aktualisieren.
func TestBatchesOnPages(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.9.0", false)
	a2 := e.enroll("BUERO-02", "0.9.0", false)
	ctx := context.Background()

	body := e.do("GET", "/", nil).Body.String()
	for _, want := range []string{`<script src="/static/refresh.js" defer></script>`, `id="aktionen" data-live`, `id="kacheln" data-live`,
		`id="aufmerksamkeit" data-live`, `id="pcs-liste" data-live`} {
		if !strings.Contains(body, want) {
			t.Errorf("Übersicht ohne %s", want)
		}
	}
	if strings.Contains(body, `<h2 id="act">`) {
		t.Error("Aktionen ohne Aufträge")
	}

	e.do("POST", "/pcs/alle/defender", url.Values{"csrf": {csrf}, "id": {a1, a2}, "zurueck": {"/"}})
	body = e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, "Defender-Update auf 2 PCs") || !strings.Contains(body, "0 von 2 erledigt · 2 warten") ||
		!strings.Contains(body, `<svg class="bar"`) || !strings.Contains(body, `aria-label="0 von 2 erledigt · 2 warten"`) {
		t.Fatalf("Aktion fehlt:\n%s", body)
	}
	jobs, _ := e.st.ListJobs(ctx, a1, 5)
	if err := e.st.Ack(ctx, a1, protocol.Ack{CommandID: jobs[0].Command.ID, Status: protocol.AckAccepted}, e.now); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, "0 von 2 erledigt · 1 läuft · 1 wartet") || !strings.Contains(body, `class="seg-run" x="0.00" y="0" width="50.00"`) {
		t.Errorf("Stand nach der Annahme:\n%s", body)
	}
	if body := e.do("GET", "/pcs", nil).Body.String(); strings.Contains(body, `id="aktionen"`) {
		t.Error("Aktionen gehören nur auf die Übersicht")
	}

	if _, err := e.srv.Agents.Enqueue(ctx, store.Actor{User: "martin"}, a2, protocol.CmdAgentUpdate, protocol.AgentUpdateParams{Version: "0.9.1"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", "/update", nil).Body.String()
	for _, want := range []string{"Agent-Update 0.9.1 · BUERO-02", "0 von 1 erledigt · 1 wartet", `id="verteilungen" data-live`, `id="updates" data-live`} {
		if !strings.Contains(body, want) {
			t.Errorf("WinFleet-Updates ohne %q", want)
		}
	}
	if strings.Contains(body, "Defender-Update") {
		t.Error("WinFleet-Updates zeigt fremde Aktionen")
	}
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, "Agent-Update 0.9.1 · BUERO-02") {
		t.Error("Übersicht ohne Verteilung")
	}
}

// Nachladen im Hintergrund hält eine Sitzung nicht über den Ablauf nach
// Inaktivität hinaus am Leben.
func TestBackgroundKeepsIdle(t *testing.T) {
	for _, bg := range []bool{false, true} {
		e := newEnv(t)
		e.loggedIn()
		e.now = e.now.Add(store.SessionIdle - 5*time.Minute)
		var hdr []string
		if bg {
			hdr = []string{RefreshHeader, "1"}
		}
		if w := e.do("GET", "/", nil, hdr...); w.Code != http.StatusOK {
			t.Fatalf("Hintergrund %v: %d", bg, w.Code)
		}
		e.now = e.now.Add(10 * time.Minute)
		w := e.do("GET", "/", nil)
		if expired := w.Code == http.StatusSeeOther; expired != bg {
			t.Errorf("Hintergrund %v: Sitzung abgelaufen %v (%d)", bg, expired, w.Code)
		}
	}
	// Ein POST zählt immer, auch mit dem Kopf.
	e := newEnv(t)
	e.loggedIn()
	r, _ := http.NewRequest("POST", "/", nil)
	r.Header.Set(RefreshHeader, "1")
	if background(r) {
		t.Error("POST als Hintergrund gewertet")
	}
}

// /live meldet Änderungen ohne Daten und verlangt eine Sitzung.
func TestLiveAll(t *testing.T) {
	e := newEnv(t)
	e.srv.Live = live.New()
	e.srv.Version = "9.9.9"
	if w := e.do("GET", "/live", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("ohne Sitzung: %d", w.Code)
	}
	e.loggedIn()
	old := liveAllDebounce
	liveAllDebounce = 10 * time.Millisecond
	defer func() { liveAllDebounce = old }()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", "https://winfleet.test/live", nil)
	r.Header.Set("Accept", "text/event-stream")
	r.AddCookie(&http.Cookie{Name: CookieName, Value: e.jar})
	w := httptest.NewRecorder()
	go func() {
		time.Sleep(50 * time.Millisecond)
		e.srv.Live.Publish("a1")
	}()
	e.h.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Header().Get("Content-Type") != "text/event-stream; charset=utf-8" || !strings.Contains(body, ": verbunden") ||
		!strings.Contains(body, "event: version\ndata: 9.9.9\n\n") || !strings.Contains(body, "data: change") {
		t.Errorf("Strom: %q", body)
	}
}
