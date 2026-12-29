package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestSoftwareFromBrowser(t *testing.T) {
	e := newEnv(t)
	// Die Aufträge des Testagents nutzen die echte Uhr.
	e.now = time.Now().UTC()
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.7.0", false)
	b := e.enroll("BUERO-02", "0.6.0", false)
	e.st.SaveInventory(ctx, a, protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		{ID: "Igor.Seven", Name: "Seven Zip", Source: "winget", InstalledVersion: "25.01"}}})

	body := e.do("GET", "/software", nil).Body.String()
	if !strings.Contains(body, "Igor.Seven") || !strings.Contains(body, "derzeit BUERO-01") {
		t.Fatalf("Software:\n%s", body)
	}

	// Suche über den einzigen PC, der suchen kann.
	if w := e.do("POST", "/software/suche", url.Values{"csrf": {csrf}, "q": {"a;b"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unzulässiger Suchbegriff: %d", w.Code)
	}
	w := e.do("POST", "/software/suche", url.Values{"csrf": {csrf}, "q": {"7-Zip"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/software/suche/") {
		t.Fatalf("Suche: %d %s", w.Code, loc)
	}
	sid := strings.TrimPrefix(loc, "/software/suche/")
	j, _ := e.st.GetJob(ctx, sid)
	if j.AgentID != a || j.Command.Name != protocol.CmdWingetSearch {
		t.Fatalf("Suchauftrag: %+v", j)
	}
	if body := e.do("GET", loc, nil).Body.String(); !strings.Contains(body, `http-equiv="refresh"`) {
		t.Errorf("wartende Suche lädt nicht neu:\n%s", body)
	}
	data, _ := json.Marshal(protocol.SearchData{Query: "7-Zip", Hits: []protocol.SearchHit{
		{ID: "7zip.7zip", Name: "7-Zip <b>fett</b>", Version: "26.06"}, {ID: "bad;id", Name: "kaputt"}}})
	if err := e.st.SaveResult(ctx, a, protocol.Result{CommandID: sid, Status: protocol.AckDone, StartedAt: e.now, FinishedAt: e.now, Data: data}); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", loc, nil).Body.String()
	if strings.Contains(body, `http-equiv="refresh"`) || !strings.Contains(body, "7-Zip &lt;b&gt;fett&lt;/b&gt;") ||
		strings.Contains(body, "kaputt") || !strings.Contains(body, "/software/paket/7zip.7zip?suche="+sid) {
		t.Fatalf("Treffer:\n%s", body)
	}
	body = e.do("GET", "/software/paket/7zip.7zip?suche="+sid, nil).Body.String()
	if !strings.Contains(body, "7-Zip &lt;b&gt;fett&lt;/b&gt;") || !strings.Contains(body, "26.06") || !strings.Contains(body, "installiert auf 0 von 2 PCs") {
		t.Fatalf("Paketseite:\n%s", body)
	}

	// Installation auf zwei PCs, mit Bestätigung von Name und Anzahl.
	body = e.do("POST", "/software/auftrag", url.Values{"csrf": {csrf}, "aktion": {"install"}, "paket": {"7zip.7zip"}, "name": {"7-Zip"}, "id": {a, b}}).Body.String()
	if !strings.Contains(body, "7-Zip auf 2 PCs installieren?") || hidden(body)["anzahl"] != "2" {
		t.Fatalf("Bestätigung:\n%s", body)
	}
	w = e.do("POST", "/software/auftrag/start", url.Values{"csrf": {csrf}, "aktion": {"install"}, "paket": {"7zip.7zip"}, "id": {a, b}, "anzahl": {"2"}})
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "ok=auftrag-2") {
		t.Fatalf("Start: %d %s", w.Code, w.Header().Get("Location"))
	}
	jobs, _ := e.st.SoftwareJobs(ctx, "7zip.7zip", 10)
	if len(jobs) != 2 || jobs[0].Command.ExpiresAt.Sub(jobs[0].Command.IssuedAt) != 7*24*time.Hour {
		t.Fatalf("Aufträge: %+v", jobs)
	}
	body = e.do("POST", "/software/auftrag", url.Values{"csrf": {csrf}, "aktion": {"install"}, "paket": {"7zip.7zip"}, "id": {a, b}}).Body.String()
	if !strings.Contains(body, "gleicher Auftrag schon offen") || !strings.Contains(body, "Kein PC bleibt übrig") {
		t.Errorf("doppelter Auftrag nicht erkannt:\n%s", body)
	}

	// Entfernen: nur wo installiert, mit Eingabe der Paket-ID.
	form := url.Values{"csrf": {csrf}, "aktion": {"uninstall"}, "paket": {"Igor.Seven"}, "id": {a, b}}
	body = e.do("POST", "/software/auftrag", form).Body.String()
	if !strings.Contains(body, "auf 1 PC entfernen?") || !strings.Contains(body, "BUERO-02 (laut Inventar nicht installiert)") || !strings.Contains(body, `name="bestaetigung"`) {
		t.Fatalf("Bestätigung Entfernen:\n%s", body)
	}
	form.Set("anzahl", "1")
	if w := e.do("POST", "/software/auftrag/start", form); w.Code != http.StatusBadRequest {
		t.Errorf("ohne Eingabe der Paket-ID: %d", w.Code)
	}
	form.Set("bestaetigung", "Igor.Seven")
	form.Set("anzahl", "2")
	if w := e.do("POST", "/software/auftrag/start", form); w.Code != http.StatusConflict {
		t.Errorf("falsche Anzahl: %d", w.Code)
	}
	form.Set("anzahl", "1")
	if w := e.do("POST", "/software/auftrag/start", form); w.Code != http.StatusSeeOther {
		t.Fatalf("Entfernen: %d", w.Code)
	}
	if open, _ := e.st.OpenPackageJob(ctx, a, protocol.CmdWingetUninstall, "Igor.Seven", time.Now()); !open {
		t.Error("Auftrag Entfernen fehlt")
	}
	// Beide stehen in der Übersicht unter Aktionen, mit Verweis aufs Paket.
	body = e.do("GET", "/", nil).Body.String()
	for _, want := range []string{"Installieren 7zip.7zip auf 2 PCs", "Entfernen Igor.Seven · ", `href="/software/paket/7zip.7zip">Paket</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("Übersicht ohne %q", want)
		}
	}

	// Abbrechen, solange nicht abgeholt.
	var bJob string
	for _, j := range jobs {
		if j.AgentID == b {
			bJob = j.Command.ID
		}
	}
	if w := e.do("POST", "/software/auftraege/"+bJob+"/abbrechen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("Abbrechen: %d", w.Code)
	}
	if j, _ := e.st.GetJob(ctx, bJob); j.Status != "cancelled" {
		t.Errorf("Status %s", j.Status)
	}
	if w := e.do("POST", "/software/auftraege/"+bJob+"/abbrechen", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Errorf("zweimal abgebrochen: %d", w.Code)
	}
	body = e.do("GET", "/software/auftraege", nil).Body.String()
	if !strings.Contains(body, "abgebrochen") || !strings.Contains(body, "Entfernen") || !strings.Contains(body, "verfällt") {
		t.Errorf("Auftragsliste:\n%s", body)
	}

	// Freigabe für automatisches Uninstall-Install geht in die Policy.
	if w := e.do("POST", "/software/paket/Igor.Seven/freigabe", url.Values{"csrf": {csrf}, "auto": {"1"}, "notiz": {"Installer zickt"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Freigabe: %d", w.Code)
	}
	eff, _ := policy.ForAgent(ctx, e.st, a, e.now)
	if !eff.Policy.ReinstallAllowed("Igor.Seven") {
		t.Errorf("Policy ohne Freigabe: %+v", eff.Policy)
	}

	// Gescheitertes Uninstall-Install erscheint deutlich.
	rid, _ := fakeAgents{e.st}.Enqueue(ctx, store.Actor{User: "d.admin"}, a, protocol.CmdWingetReinstall, protocol.PackageParams{ID: "Igor.Seven"}, time.Hour)
	data, _ = json.Marshal(protocol.UpgradeData{Package: protocol.PackageResult{ID: "Igor.Seven", Name: "Seven Zip",
		Outcome: protocol.OutcomeMissingAfterFailure, Step: protocol.StepRestore, Detail: "Das Programm fehlt."}})
	e.st.SaveResult(ctx, a, protocol.Result{CommandID: rid, Status: protocol.AckFailed, Error: protocol.OutcomeMissingAfterFailure,
		StartedAt: time.Now(), FinishedAt: time.Now(), Data: data})
	body = e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, "Programm fehlt") || !strings.Contains(body, "Seven Zip fehlt nach einem Auftrag") {
		t.Fatalf("Übersicht ohne Hinweis:\n%s", body)
	}
	body = e.do("GET", "/software/paket/Igor.Seven", nil).Body.String()
	if !strings.Contains(body, "Fehlt auf 1 PC") || !strings.Contains(body, "fehlt nach Uninstall-Install") || !strings.Contains(body, "freigegeben") {
		t.Fatalf("Paketseite ohne Hinweis:\n%s", body)
	}
	alerts, _ := e.st.OpenAlerts(ctx)
	if len(alerts) != 1 {
		t.Fatalf("%+v", alerts)
	}
	if w := e.do("POST", "/software/hinweise/"+itoa(alerts[0].ID)+"/erledigt", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("Erledigt: %d", w.Code)
	}
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, `t-crit">Programm fehlt`) {
		t.Error("Hinweis nach Erledigt noch da")
	}
}
