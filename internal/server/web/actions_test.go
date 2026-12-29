package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestBatchVisible(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	keep := 15 * time.Minute
	ended := func(ago time.Duration, err bool) batch {
		b := batch{Ended: now.Add(-ago), HasError: err, last: now.Add(-time.Hour)}
		return b
	}
	for _, c := range []struct {
		name      string
		b         batch
		dismissed time.Time
		want      bool
	}{
		{"läuft", batch{Active: true, last: now}, time.Time{}, true},
		{"läuft, früher geschlossen", batch{Active: true, last: now}, now.Add(-time.Minute), true},
		{"ohne Fehler, gerade beendet", ended(14*time.Minute, false), time.Time{}, true},
		{"ohne Fehler, Dauer vorbei", ended(15*time.Minute, false), time.Time{}, false},
		{"ohne Fehler, geschlossen", ended(time.Minute, false), now, false},
		{"mit Fehler, lange her", ended(30*24*time.Hour, true), time.Time{}, true},
		{"mit Fehler, geschlossen", ended(time.Hour, true), now.Add(-time.Minute), false},
		{"geschlossen, danach neuer Auftrag", batch{Ended: now, HasError: true, last: now}, now.Add(-time.Minute), true},
	} {
		if got := c.b.visible(now, keep, c.dismissed); got != c.want {
			t.Errorf("%s: sichtbar %v, erwartet %v", c.name, got, c.want)
		}
	}
	// Abgebrochen ist kein Fehler.
	j := testJob("a", protocol.CmdDefenderUpdate, nil, now, "cancelled")
	if b := groupBatches([]store.Job{j}, nil, now)[0]; b.HasError || b.Active || b.Cancelled != 1 {
		t.Errorf("abgebrochen: %+v", b)
	}
}

// clockAgents legt Aufträge zur Uhr der Testumgebung an (fakeAgents nimmt
// die echte Zeit).
type clockAgents struct {
	fakeAgents
	now *time.Time
}

func (f clockAgents) Enqueue(ctx context.Context, a store.Actor, id string, name protocol.Name, params any, lifetime time.Duration) (string, error) {
	c, err := protocol.NewCommand(protocol.NewID(), name, params, *f.now, lifetime)
	if err != nil {
		return "", err
	}
	return c.ID, f.st.EnqueueJob(ctx, a, id, c, *f.now)
}

// Ablauf in der Übersicht: Aktion läuft, endet ohne Fehler und verschwindet
// nach der Dauer; mit Fehler bleibt sie, bis jemand sie schließt.
func TestActionLifecycle(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = clockAgents{fakeAgents{e.st}, &e.now}
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.9.0", false)
	a2 := e.enroll("BUERO-02", "0.9.0", false)
	ctx := context.Background()
	finish := func(agent string, status protocol.AckStatus) {
		t.Helper()
		jobs, _ := e.st.ListJobs(ctx, agent, 1)
		if err := e.st.SaveResult(ctx, agent, protocol.Result{CommandID: jobs[0].Command.ID, Status: status, Error: map[bool]string{true: "script_failed"}[status == protocol.AckFailed],
			StartedAt: e.now, FinishedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	shows := func(want string) bool { return strings.Contains(e.do("GET", "/", nil).Body.String(), want) }

	e.do("POST", "/pcs/alle/defender", url.Values{"csrf": {csrf}, "id": {a1, a2}, "zurueck": {"/"}})
	body := e.do("GET", "/", nil).Body.String()
	id := ""
	if i := strings.Index(body, `id="aktion-`); i >= 0 {
		id = body[i+len(`id="aktion-`) : i+len(`id="aktion-`)+strings.Index(body[i+len(`id="aktion-`):], `"`)]
	}
	if id == "" || strings.Contains(body, `action="/aktionen/`) {
		t.Fatalf("laufende Aktion ohne id oder mit Schließen:\n%s", body)
	}
	if w := e.do("POST", "/aktionen/"+id+"/schliessen", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Errorf("laufende Aktion schließen: %d", w.Code)
	}

	finish(a1, protocol.AckDone)
	finish(a2, protocol.AckDone)
	e.now = e.now.Add(14 * time.Minute)
	if !shows("abgeschlossen</span>") || !shows(`aria-label="Aktion Defender-Update auf 2 PCs schließen"`) {
		t.Fatal("beendete Aktion fehlt vor Ablauf der Dauer")
	}
	e.now = e.now.Add(2 * time.Minute)
	if shows("Defender-Update auf 2 PCs") {
		t.Error("beendete Aktion ohne Fehler nach 15 Minuten noch sichtbar")
	}

	// Mit Fehler: bleibt, bis jemand schließt.
	e.do("POST", "/pcs/alle/defender", url.Values{"csrf": {csrf}, "id": {a1, a2}, "zurueck": {"/"}})
	finish(a1, protocol.AckDone)
	finish(a2, protocol.AckFailed)
	e.now = e.now.Add(25 * time.Minute) // länger als die Dauer, kürzer als der Ablauf der Sitzung
	body = e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, "abgeschlossen, mit Fehlern") || !strings.Contains(body, "1 von 2 erledigt · 1 fehlgeschlagen") ||
		strings.Index(body, "BUERO-02") > strings.Index(body, "BUERO-01") {
		t.Fatalf("Aktion mit Fehler (BUERO-02 zuerst):\n%s", body)
	}
	i := strings.Index(body, `id="aktion-`)
	id = body[i+len(`id="aktion-`) : i+len(`id="aktion-`)+strings.Index(body[i+len(`id="aktion-`):], `"`)]
	w := e.do("POST", "/aktionen/"+id+"/schliessen", url.Values{"csrf": {csrf}, "zurueck": {"/agent-versionen"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/agent-versionen" {
		t.Fatalf("Schließen: %d %s", w.Code, w.Header().Get("Location"))
	}
	if shows("Defender-Update auf 2 PCs") {
		t.Error("geschlossene Aktion noch sichtbar")
	}
	list, _ := e.st.Audit(ctx, 5)
	if list[0].Action != store.ActionDismiss || list[0].Target != id || !strings.Contains(list[0].Detail, "1 fehlgeschlagen") {
		t.Errorf("Audit: %+v", list[0])
	}
	if w := e.do("POST", "/aktionen/kein-auftrag/schliessen", url.Values{"csrf": {csrf}}); w.Code != http.StatusNotFound {
		t.Errorf("unbekannte Aktion: %d", w.Code)
	}
	if w := e.do("POST", "/aktionen/"+id+"/schliessen", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
}

// Die Dauer ist auf der Seite Webinterface einstellbar und geht nicht an die PCs.
func TestActionKeepSetting(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	before, _ := policy.Load(ctx, e.st)
	pol := func(d policy.Data) string {
		return policy.Resolve(policy.Target{AgentID: "a"}, d.Settings, d.Rules, e.now).Policy.Version
	}
	body := e.do("GET", "/einstellungen/webinterface", nil).Body.String()
	if !strings.Contains(body, `<option value="15" selected>15 Minuten</option>`) {
		t.Fatalf("Standard 15 fehlt:\n%s", body)
	}
	if w := e.do("POST", "/einstellungen/webinterface", url.Values{"csrf": {csrf}, "action_keep": {"7"}}); w.Code != http.StatusBadRequest {
		t.Errorf("ungültige Dauer: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/webinterface", url.Values{"csrf": {csrf}, "action_keep": {"60"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Speichern: %d", w.Code)
	}
	if n, _ := e.srv.actionKeepMinutes(ctx); n != 60 {
		t.Errorf("Dauer %d, erwartet 60", n)
	}
	if body := e.do("GET", "/einstellungen/webinterface?ok=gespeichert", nil).Body.String(); !strings.Contains(body, `<option value="60" selected>`) ||
		!strings.Contains(body, "Gespeichert.") {
		t.Error("Seite zeigt die neue Dauer nicht")
	}
	after, _ := policy.Load(ctx, e.st)
	if pol(before) != pol(after) {
		t.Error("Einstellung des Webinterfaces ändert die Policy der PCs")
	}
	list, _ := e.st.Audit(ctx, 3)
	if list[0].Action != "setting.set" || !strings.Contains(list[0].Detail, settingActionKeep+"=60") {
		t.Errorf("Audit: %+v", list[0])
	}
}
