package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

const (
	uidNormal  = "11111111-0000-0000-0000-000000000001"
	uidDriver  = "22222222-0000-0000-0000-000000000002"
	uidFeature = "33333333-0000-0000-0000-000000000003"
	uidInput   = "44444444-0000-0000-0000-000000000004"
	uidLocked  = "55555555-0000-0000-0000-000000000005"
)

func choiceUpdates() []protocol.PendingUpdate {
	return []protocol.PendingUpdate{
		{ID: "KB5000001", KBs: []string{"KB5000001"}, UpdateID: uidNormal, Title: "Kumulatives <i>Update"},
		{ID: "update:22222222", UpdateID: uidDriver, Title: "Contoso - System", Kind: protocol.UpdateDriver, Skipped: "driver", UserInput: true,
			Maker: "Contoso", Model: "Gerät <b>", Date: "2026-11-05", Size: 1500000},
		{ID: "KB5000003", KBs: []string{"KB5000003"}, UpdateID: uidFeature, Title: "Windows 11, Version 27H2", Kind: protocol.UpdateFeature, Skipped: "feature_update"},
		{ID: "KB5000004", KBs: []string{"KB5000004"}, UpdateID: uidInput, Title: "Fragt nach", Skipped: "user_input", UserInput: true},
		{ID: "KB5000005", KBs: []string{"KB5000005"}, UpdateID: uidLocked, Title: "Gesperrtes Update"},
	}
}

// choiceEnv: zwei PCs mit Agent 0.11.0 und denselben Updates, KB5000005 ist
// ausgenommen.
func choiceEnv(t *testing.T) (e *env, csrf, a1, a2 string) {
	e = newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf = e.loggedIn()
	a1, a2 = e.enroll("BUERO-01", "0.11.0", false), e.enroll("LAGER-01", "0.11.0", false)
	for _, id := range []string{a1, a2} {
		if _, err := e.st.SaveUpdateStatus(context.Background(), id, protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now, Updates: choiceUpdates()}); err != nil {
			t.Fatal(err)
		}
	}
	e.exclude("KB5000005")
	return e, csrf, a1, a2
}

func (e *env) exclude(kb string) {
	e.t.Helper()
	if _, err := e.st.AddExclusion(context.Background(), store.Actor{User: "cli"}, store.ExclusionRule{Scope: store.ScopeGlobal,
		Kind: protocol.ExclusionKB, Target: kb, Action: "exclude", Reason: "Drucker"}, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// job stellt einen Auftrag zur Uhrzeit der Testumgebung ein.
func (e *env) job(id string, name protocol.Name, params any) {
	e.t.Helper()
	c, err := protocol.NewCommand(protocol.NewID(), name, params, e.now, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.EnqueueJob(context.Background(), store.Actor{User: "x"}, id, c, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// chosenUpdates liefert die Updates aus dem neuesten Lauf-Auftrag eines PCs.
func (e *env) chosenUpdates(id string) (protocol.RunNowParams, int) {
	e.t.Helper()
	jobs, err := e.st.ListJobs(context.Background(), id, 20)
	if err != nil {
		e.t.Fatal(err)
	}
	var p protocol.RunNowParams
	n := 0
	for _, j := range jobs {
		if j.Command.Name == protocol.CmdRunNow {
			if n++; n == 1 {
				json.Unmarshal(j.Command.Params, &p)
			}
		}
	}
	return p, n
}

// Häkchen auf der PC-Seite: offene vorgewählt, Treiber und Funktionsupdate
// nicht, Ausgenommenes und was eine Eingabe braucht gar nicht wählbar.
func TestChoiceOnPCPage(t *testing.T) {
	e, csrf, a1, _ := choiceEnv(t)
	body := e.do("GET", "/pcs/"+a1, nil).Body.String()
	wantAll(t, "PC-Seite", body, "1 offen, 1 ausgenommen, 3 optional", `name="update" value="`+uidNormal+`" checked`, `name="update" value="`+uidDriver+`" aria`,
		`name="update" value="`+uidFeature+`" aria`, "Contoso · Gerät &lt;b&gt; · vom 05.11.2026 · bis 1,5 MB", "kann eine Eingabe am PC verlangen",
		`art=kb&amp;ziel=KB5000001#new`, `art=update&amp;ziel=`+uidDriver+`#new`, "Ausgewählte installieren …", "Kumulatives &lt;i&gt;Update")
	for _, uid := range []string{uidInput, uidLocked} {
		if strings.Contains(body, `value="`+uid+`"`) {
			t.Errorf("%s ist wählbar", uid)
		}
	}
	wantAll(t, "Übersicht", e.do("GET", "/", nil).Body.String(), "+3 optional", `<div class="tvalue">2</div><div class="muted small">auf 2 PCs</div>`)
	// Ein offener Lauf sperrt den Knopf, und der Start überspringt den PC.
	e.job(a1, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU}})
	if body = e.do("GET", "/pcs/"+a1, nil).Body.String(); !strings.Contains(body, `class="btn" disabled title="Ein Lauf ist angefordert; der PC ist noch nicht fertig">`) {
		t.Error("Knopf trotz offenem Lauf frei")
	}
	w := e.do("POST", "/pcs/updates/start", url.Values{"csrf": {csrf}, "id": {a1}, "wahl": {a1 + " " + uidNormal}})
	if _, n := e.chosenUpdates(a1); n != 1 || !strings.HasSuffix(w.Header().Get("Location"), "auswahl-0-1-0") {
		t.Errorf("offener Lauf: %d Aufträge, %s", n, w.Header().Get("Location"))
	}
}

// Offene Updates: ein Häkchen gilt für alle PCs, die Bestätigung zeigt je PC,
// was er bekommt, und der Start nimmt nur die angehakten PCs.
func TestChoiceOverAllPCs(t *testing.T) {
	e, csrf, a1, a2 := choiceEnv(t)
	body := e.do("GET", "/offene-updates", nil).Body.String()
	wantAll(t, "Offene Updates", body, `name="update" value="KB5000001" checked`, `name="update" value="update:22222222" aria`, "<h3>Optional</h3>",
		"kann eine Eingabe am PC verlangen", "Dazu 2 durch", `bereich=global&amp;art=update&amp;ziel=`+uidDriver)
	if strings.Contains(body, "Windows Update auf diese") {
		t.Error("Hinweis auf alte Agents ohne solche")
	}

	form := url.Values{"csrf": {csrf}, "update": {"KB5000001", "update:22222222", "KB5000005"}, "zurueck": {"/offene-updates"}}
	w := e.do("POST", "/pcs/updates", form)
	body = w.Body.String()
	wantAll(t, "Bestätigung", body, "2 Updates auf 2 PCs installieren?", `value="`+a1+" "+uidNormal+`"`, `value="`+a2+" "+uidDriver+`"`,
		`name="id" value="`+a1+`" checked`, "BUERO-01: Gesperrtes Update (Ausnahme global: Drucker)", "nur wenn niemand angemeldet ist", "Treiber laufen still")
	if strings.Contains(body, "verstanden") || strings.Contains(body, a1+" "+uidLocked) {
		t.Error("Hürde ohne Funktionsupdate oder ausgenommenes Update in der Liste")
	}
	if n := func() int { _, n := e.chosenUpdates(a1); return n }(); n != 0 {
		t.Fatal("Bestätigung hat schon etwas gestartet")
	}

	// Nur LAGER-01 bleibt angehakt; die Zeilen von BUERO-01 gehen mit ab,
	// zählen aber nicht.
	start := url.Values{"csrf": {csrf}, "zurueck": {"/offene-updates"}, "id": {a2},
		"wahl": {a1 + " " + uidNormal, a2 + " " + uidNormal, a2 + " " + uidDriver}}
	w = e.do("POST", "/pcs/updates/start", start)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/pcs/"+a2+"?ok=auswahl-1-0-0" {
		t.Fatalf("Start: %d %s\n%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if _, n := e.chosenUpdates(a1); n != 0 {
		t.Error("abgewählter PC hat einen Auftrag")
	}
	p, n := e.chosenUpdates(a2)
	if n != 1 || !slices.Equal(p.Updates, []string{uidNormal, uidDriver}) || !slices.Equal(p.Parts, []protocol.Part{protocol.PartWU, protocol.PartReboot}) {
		t.Errorf("%d %+v", n, p)
	}
	jobs, _ := e.st.ListJobs(context.Background(), a2, 1)
	if key, label := batchKey(jobs[0]); label != "Ausgewählte Windows-Updates" || !strings.HasSuffix(key, "|auswahl") {
		t.Errorf("Aktion %q %q", key, label)
	}
}

// Zwischen Bestätigung und Start kommt eine Ausnahme dazu: Sie gewinnt, und
// die Meldung sagt es.
func TestChoiceChecksAgainAtStart(t *testing.T) {
	e, csrf, a1, _ := choiceEnv(t)
	e.exclude("KB5000001")
	start := func(wahl ...string) (int, string) {
		v := url.Values{"csrf": {csrf}, "zurueck": {"/pcs/" + a1}, "id": {a1}}
		for _, u := range wahl {
			v.Add("wahl", a1+" "+u)
		}
		w := e.do("POST", "/pcs/updates/start", v)
		return w.Code, w.Header().Get("Location")
	}
	if code, loc := start(uidNormal, uidInput); code != http.StatusSeeOther || loc != "/pcs/"+a1+"?ok=auswahl-0-0-2" {
		t.Errorf("alles gesperrt: %d %s", code, loc)
	}
	if _, n := e.chosenUpdates(a1); n != 0 {
		t.Fatal("gesperrtes Update gestartet")
	}
	wantAll(t, "Meldung", e.do("GET", "/pcs/"+a1+"?ok=auswahl-0-0-2", nil).Body.String(), "Es wurde nichts gestartet. 2 Updates ausgelassen")
	if code, loc := start(uidNormal, uidDriver); code != http.StatusSeeOther || !strings.HasSuffix(loc, "auswahl-1-0-1") {
		t.Errorf("eines gesperrt: %d %s", code, loc)
	}
	if p, _ := e.chosenUpdates(a1); !slices.Equal(p.Updates, []string{uidDriver}) {
		t.Errorf("%+v", p)
	}
	if code, _ := start("keine-kennung"); code != http.StatusBadRequest {
		t.Errorf("falsche Kennung: %d", code)
	}
	if w := e.do("POST", "/pcs/updates", url.Values{"csrf": {csrf}}); w.Code != http.StatusBadRequest {
		t.Errorf("ohne Häkchen: %d", w.Code)
	}
}

// Funktionsupdate: eigene Warnung, Stand der Sicherung je PC und ein
// zusätzliches Häkchen, das auch der Server verlangt.
func TestChoiceFeatureUpdate(t *testing.T) {
	e, csrf, a1, a2 := choiceEnv(t)
	ctx := context.Background()
	id := protocol.NewID()
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: id, AgentID: a1, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-5 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishBackupRun(ctx, id, "s", "", 1, 1, e.now.Add(-4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	confirm := func() string {
		return e.do("POST", "/pcs/updates", url.Values{"csrf": {csrf}, "update": {"KB5000003"}, "zurueck": {"/offene-updates"}}).Body.String()
	}
	wantAll(t, "Bestätigung", confirm(), "eine neue Windows-Version", `name="verstanden" value="1" required`, `<span class="muted">letzte Sicherung vor 4 h</span>`,
		`<span class="badge t-warn">noch keine Sicherung mit WinFleet</span>`, "Beginnen Sie mit einem PC")
	start := url.Values{"csrf": {csrf}, "id": {a2}, "wahl": {a2 + " " + uidFeature}}
	if w := e.do("POST", "/pcs/updates/start", start); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Ich habe verstanden") {
		t.Errorf("ohne Häkchen gestartet: %d", w.Code)
	}
	if _, n := e.chosenUpdates(a2); n != 0 {
		t.Fatal("Auftrag trotz fehlendem Häkchen")
	}
	start.Set("verstanden", "1")
	if w := e.do("POST", "/pcs/updates/start", start); w.Code != http.StatusSeeOther {
		t.Errorf("mit Häkchen: %d", w.Code)
	}
	if p, _ := e.chosenUpdates(a2); !slices.Equal(p.Updates, []string{uidFeature}) {
		t.Errorf("%+v", p)
	}
}

// Ältere Agents kennen keine Auswahl: kein Häkchen, kein Auftrag.
func TestChoiceNeedsNewAgent(t *testing.T) {
	e, csrf, _, _ := choiceEnv(t)
	old := e.enroll("ALT-01", "0.10.13", false)
	if _, err := e.st.SaveUpdateStatus(context.Background(), old, protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now, Updates: choiceUpdates()}); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/pcs/"+old, nil).Body.String(); strings.Contains(body, `name="update"`) || strings.Contains(body, "Ausgewählte installieren …</button>") ||
		!strings.Contains(body, "auswählbar ab Agent 0.11.0") {
		t.Error("Häkchen bei altem Agent")
	}
	wantAll(t, "Offene Updates", e.do("GET", "/offene-updates", nil).Body.String(), "ALT-01: Auswählen geht ab Agent 0.11.0", "Windows Update auf diesem PC")
	w := e.do("POST", "/pcs/updates/start", url.Values{"csrf": {csrf}, "id": {old}, "wahl": {old + " " + uidNormal}})
	if _, n := e.chosenUpdates(old); n != 0 || !strings.HasSuffix(w.Header().Get("Location"), "auswahl-0-0-1") {
		t.Errorf("Auftrag an alten Agent: %d %s", n, w.Header().Get("Location"))
	}
	// Agent schon neu, die Meldung noch vom alten: erst nach der Suche.
	first := e.enroll("NEU-01", "0.11.0", false)
	if _, err := e.st.SaveUpdateStatus(context.Background(), first, protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now,
		Updates: []protocol.PendingUpdate{{ID: "KB5000001", KBs: []string{"KB5000001"}, Title: "x"}}}); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "PC-Seite", e.do("GET", "/pcs/"+first, nil).Body.String(), "auswählbar nach der nächsten Suche")
}
