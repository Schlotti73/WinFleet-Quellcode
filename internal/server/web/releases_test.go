package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

func agentRelease(version, minVersion string) release.Agent {
	sum := strings.Repeat("ab", 32)
	return release.Agent{Kind: release.KindAgent, Version: version, MinVersion: minVersion, File: release.AgentFile, Size: 100, SHA256: sum,
		ScriptsSHA256: sum, Runtime: release.RuntimeRef{Version: "1.0.1", ZipSHA256: sum, ManifestSHA256: sum}, Created: time.Now()}
}

func TestReleasesPage(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	old := e.enroll("ALT-01", "0.6.0", false)
	cur := e.enroll("BUERO-01", "0.8.0", false)
	done := e.enroll("NEU-01", "0.8.1", false)
	if _, err := e.st.AddAgentRelease(ctx, store.Actor{User: "cli"}, agentRelease("0.8.1", "0.7.0"), true, e.now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.AddAgentRelease(ctx, store.Actor{User: "cli"}, agentRelease("0.8.2", "0.7.0"), false, e.now); err != nil {
		t.Fatal(err)
	}

	body := e.do("GET", "/update", nil).Body.String()
	for _, want := range []string{"0.8.1", "ohne Prüfung importiert", "BUERO-01", "Verteilen"} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite ohne %q", want)
		}
	}
	// Eine ungeprüft importierte Version lässt sich weder freigeben noch
	// verteilen.
	if w := e.do("POST", "/agent-versionen/0.8.2/freigabe", url.Values{"csrf": {csrf}, "an": {"1"}}); w.Code != http.StatusBadRequest {
		t.Errorf("ungeprüfte Freigabe: %d", w.Code)
	}
	if w := e.do("POST", "/agent-versionen/verteilen", url.Values{"csrf": {csrf}, "version": {"0.8.2"}, "id": {cur}}); w.Code != http.StatusBadRequest {
		t.Errorf("ungeprüft verteilt: %d", w.Code)
	}

	// Freigeben: Ältere Agents gelten danach als veraltet, gemessen an 0.8.1.
	if w := e.do("POST", "/agent-versionen/0.8.1/freigabe", url.Values{"csrf": {csrf}, "an": {"1"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Freigabe: %d", w.Code)
	}
	if v, _ := e.st.ApprovedVersion(ctx); v != "0.8.1" {
		t.Errorf("freigegeben: %q", v)
	}
	if !strings.Contains(e.do("GET", "/", nil).Body.String(), "freigegeben ist 0.8.1") {
		t.Error("Übersicht nennt die freigegebene Version nicht")
	}

	// Verteilen: Bestätigung mit Name und Anzahl, übersprungen wird, wer
	// schon neuer ist oder unter der Mindestversion liegt.
	form := url.Values{"csrf": {csrf}, "version": {"0.8.1"}, "id": {old, cur, done}}
	body = e.do("POST", "/agent-versionen/verteilen", form).Body.String()
	if !strings.Contains(body, "auf 1 PC verteilen") || !strings.Contains(body, "BUERO-01") ||
		!strings.Contains(body, "unter der Mindestversion") || !strings.Contains(body, "hat schon 0.8.1") {
		t.Errorf("Bestätigung: %s", body)
	}
	if w := e.do("POST", "/agent-versionen/verteilen/start", form); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "verteilt-1-2") {
		t.Fatalf("Start: %d %s", w.Code, w.Header().Get("Location"))
	}
	jobs, _ := e.st.JobsByName(ctx, protocol.CmdAgentUpdate, 10)
	if len(jobs) != 1 || jobs[0].AgentID != cur || string(jobs[0].Command.Params) != `{"version":"0.8.1"}` ||
		jobs[0].Command.ExpiresAt.Sub(jobs[0].Command.IssuedAt) != 24*time.Hour {
		t.Fatalf("Aufträge: %+v", jobs)
	}
	// Ein zweites Verteilen überspringt den PC mit offenem Update.
	if !strings.Contains(e.do("POST", "/agent-versionen/verteilen", form).Body.String(), "Update schon offen") {
		t.Error("offenes Update nicht erkannt")
	}
	audit, _ := e.st.Audit(ctx, 20)
	var seen []string
	for _, a := range audit {
		seen = append(seen, a.Action)
	}
	if !strings.Contains(strings.Join(seen, ","), "release.approve") || !strings.Contains(strings.Join(seen, ","), "job.create") {
		t.Errorf("Audit: %v", seen)
	}
}

// Offen stehen die 3 neuesten und die freigegebene, der Rest mit Grund zum
// Aufklappen; vormarkiert ist jeder PC mit einem älteren Agent, auch offline.
func TestReleasesOlderAndPreselected(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.loggedIn()
	ctx := context.Background()
	cli := store.Actor{User: "cli"}
	for i, v := range []string{"0.7.1", "0.7.2", "0.7.3", "0.7.4", "0.7.5", "0.7.6"} {
		if _, err := e.st.AddAgentRelease(ctx, cli, agentRelease(v, "0.7.0"), true, e.now.AddDate(0, 0, i-30)); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"0.7.1", "0.7.3"} {
		if err := e.st.SetReleaseApproval(ctx, cli, v, true, e.now); err != nil {
			t.Fatal(err)
		}
	}
	old := e.enroll("ALT-01", "0.7.3", false)
	cur := e.enroll("NEU-01", "0.7.6", false)
	off := e.enroll("AUS-01", "0.7.5", false)
	e.now = e.now.Add(20 * time.Minute) // alle offline
	body := e.do("GET", "/update", nil).Body.String()
	open, older, ok := strings.Cut(body, `<details id="rel-aeltere"`)
	if !ok {
		t.Fatalf("keine Aufklappliste:\n%s", body)
	}
	older, _, _ = strings.Cut(older, "</details>")
	for _, v := range []string{"0.7.6", "0.7.5", "0.7.4", "0.7.3"} {
		if !strings.Contains(open, `<td class="mono strong">`+v) || strings.Contains(older, `<td class="mono strong">`+v) {
			t.Errorf("%s steht nicht offen", v)
		}
	}
	wantAll(t, "ältere", older, "Ältere Versionen (2)", `<td class="mono strong">0.7.1`, "Grund: davor freigegeben", `<td class="mono strong">0.7.2`, "Grund: wird beim nächsten Aufräumen gelöscht")
	for id, want := range map[string]bool{old: true, off: true, cur: false} {
		if got := strings.Contains(body, `name="id" value="`+id+`" checked`); got != want {
			t.Errorf("%s vormarkiert: %v", id, got)
		}
	}
}

// Eine Seite für Server und Agents (E46): alte Adresse leitet weiter, oben
// steht der nächste Schritt.
func TestUpdatesNextStep(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	if w := e.do("GET", "/agent-versionen?ok=freigegeben", nil); w.Code != http.StatusFound || w.Header().Get("Location") != "/update?ok=freigegeben#releases" {
		t.Fatalf("alte Adresse: %d %s", w.Code, w.Header().Get("Location"))
	}
	step := func() string {
		w := e.do("GET", "/update", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("Seite: %d", w.Code)
		}
		_, out, _ := strings.Cut(w.Body.String(), `id="upd-schritt" data-live>`)
		out, _, _ = strings.Cut(out, "</div>")
		return strings.TrimSpace(out)
	}
	if s := step(); s != "" {
		t.Errorf("ohne Versionen: %q", s)
	}
	pc := e.enroll("BUERO-01", "0.8.0", false)
	e.enroll("BUERO-02", "0.8.0", false)
	if _, err := e.st.AddAgentRelease(ctx, store.Actor{User: "cli"}, agentRelease("0.8.1", "0.7.0"), true, e.now); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "importiert", step(), "Agent 0.8.1 ist importiert, aber noch nicht freigegeben", `href="#releases"`)

	// Ein verfügbarer Server geht vor.
	e.srv.Data, e.srv.Version = t.TempDir(), "0.8.1"
	ch := release.Channel{Kind: release.KindChannel, Channel: release.ChannelPreview, Version: "0.8.2", File: release.PackageFile("0.8.2")}
	putPackage(t, e.srv.Data, ch.File)
	if err := update.SaveStatus(e.srv.Data, update.Status{CheckedAt: e.now, Available: &ch, Contents: &update.Contents{Version: "0.8.2", Server: true}}); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "Server zuerst", step(), "den Server auf 0.8.2 bringen")
	e.srv.Version = "0.8.2"

	if w := e.do("POST", "/agent-versionen/0.8.1/freigabe", url.Values{"csrf": {csrf}, "an": {"1"}}); w.Header().Get("Location") != "/update?ok=freigegeben" {
		t.Fatalf("Freigabe: %d %s", w.Code, w.Header().Get("Location"))
	}
	wantAll(t, "freigegeben", step(), "2 PCs haben einen älteren Agent als 0.8.1", `href="#verteilen"`)
	e.do("POST", "/agent-versionen/verteilen/start", url.Values{"csrf": {csrf}, "version": {"0.8.1"}, "id": {pc}})
	wantAll(t, "Verteilung", step(), "Eine Verteilung läuft", `href="#verteilungen"`)
}
