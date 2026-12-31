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
	since := now.Add(-15 * time.Minute)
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
		{"ohne Fehler, Dauer vorbei", ended(16*time.Minute, false), time.Time{}, false},
		{"ohne Fehler, geschlossen", ended(time.Minute, false), now, false},
		{"mit Fehler, lange her", ended(30*24*time.Hour, true), time.Time{}, true},
		{"mit Fehler, geschlossen", ended(time.Hour, true), now.Add(-time.Minute), false},
		{"geschlossen, danach neuer Auftrag", batch{Ended: now, HasError: true, last: now}, now.Add(-time.Minute), true},
	} {
		if got := c.b.visible(since, c.dismissed); got != c.want {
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

// Ablauf in der Übersicht mit 15 Minuten: Aktion läuft, endet ohne Fehler und
// verschwindet nach der Dauer; mit Fehler bleibt sie, bis jemand sie schließt.
func TestActionLifecycle(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = clockAgents{fakeAgents{e.st}, &e.now}
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.9.0", false)
	a2 := e.enroll("BUERO-02", "0.9.0", false)
	ctx := context.Background()
	if w := e.do("POST", "/einstellungen/webinterface", url.Values{"csrf": {csrf}, "action_keep": {"15"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Dauer: %d", w.Code)
	}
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
	if !strings.Contains(body, `<option value="0" selected>den ganzen Tag</option>`) {
		t.Fatalf("Standard „den ganzen Tag“ fehlt:\n%s", body)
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

// Ohne Einstellung bleibt alles, was heute endete, bis Mitternacht stehen.
func TestActionsStayToday(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	noon := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	since, err := e.srv.actionsSince(ctx, noon)
	if err != nil || !since.Equal(time.Date(2026, 12, 30, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("Beginn %v, %v", since, err)
	}
	for _, c := range []struct {
		name  string
		ended time.Time
		now   time.Time
		want  bool
	}{
		{"kurz nach Mitternacht beendet", since.Add(time.Minute), since.Add(23*time.Hour + 59*time.Minute), true},
		{"gestern beendet", since.Add(-time.Minute), noon, false},
		{"am nächsten Tag", since.Add(23 * time.Hour), since.Add(24*time.Hour + time.Minute), false},
	} {
		from, _ := e.srv.actionsSince(ctx, c.now)
		if got := (batch{Ended: c.ended, last: c.ended}).visible(from, time.Time{}); got != c.want {
			t.Errorf("%s: sichtbar %v", c.name, got)
		}
	}
}

// Knöpfe sind gesperrt, solange ihr Auftrag wartet oder läuft, und danach
// wieder frei; ein einzelner PC sperrt die Knöpfe für alle nicht.
func TestButtonsLockedWhileOpen(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = clockAgents{fakeAgents{e.st}, &e.now}
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.10.0", false)
	a2 := e.enroll("BUERO-02", "0.10.0", false)
	ctx := context.Background()
	has := func(path, want string) bool { return strings.Contains(e.do("GET", path, nil).Body.String(), want) }
	finish := func(agent string) {
		t.Helper()
		jobs, _ := e.st.ListJobs(ctx, agent, 1)
		if err := e.st.SaveResult(ctx, agent, protocol.Result{CommandID: jobs[0].Command.ID, Status: protocol.AckDone, StartedAt: e.now, FinishedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	pc := "/pcs/" + a1
	for _, c := range []struct{ post, free, locked string }{
		{pc + "/inventar", "Inventar aktualisieren</button>", "Inventar läuft …</button>"},
		{pc + "/windows-suche", "Jetzt suchen</button>", "Suche läuft …</button>"},
		{pc + "/defender", "Defender aktualisieren</button>", "Defender-Update läuft …</button>"},
		{pc + "/neustart", pc + `/neustart" class="btn"`, "Neustart angefordert</button>"},
	} {
		if !has(pc, c.free) || has(pc, c.locked) {
			t.Errorf("%s: vorher nicht frei", c.post)
		}
		e.now = e.now.Add(time.Second) // ListJobs sortiert nach der Zeit
		if w := e.do("POST", c.post, url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", c.post, w.Code)
		}
		if has(pc, c.free) || !has(pc, c.locked) {
			t.Errorf("%s: Knopf nicht gesperrt", c.post)
		}
		finish(a1)
		if !has(pc, c.free) || has(pc, c.locked) {
			t.Errorf("%s: nach dem Ende nicht frei", c.post)
		}
	}

	const all, busy = `href="/pcs/alle/windows-update"`, "Lauf auf mehreren PCs läuft …"
	run := func(ids ...string) {
		t.Helper()
		e.now = e.now.Add(time.Second)
		if w := e.do("POST", "/pcs/ausfuehren/start", url.Values{"csrf": {csrf}, "id": ids, "teil": {"wu"}, "zurueck": {"/"}}); w.Code != http.StatusSeeOther {
			t.Fatalf("Lauf: %d", w.Code)
		}
	}
	run(a1)
	if !has(pc, "Lauf läuft …</button>") || has(pc, pc+`/ausfuehren"`) || !has("/", all) {
		t.Error("Lauf auf einem PC: nur dessen Knopf soll gesperrt sein")
	}
	finish(a1)
	e.now = e.now.Add(3 * time.Minute) // sonst gehört der nächste Lauf zur selben Aktion
	run(a1, a2)
	if has("/", all) || !has("/", busy) || !has("/", `href="/pcs/alle/defender"`) {
		t.Error("Lauf auf mehreren PCs: Knopf für alle nicht gesperrt")
	}
	finish(a1)
	if !has("/", busy) {
		t.Error("frei, obwohl ein PC noch läuft")
	}
	finish(a2)
	if !has("/", all) || has("/", busy) {
		t.Error("nach dem Lauf nicht frei")
	}
}
