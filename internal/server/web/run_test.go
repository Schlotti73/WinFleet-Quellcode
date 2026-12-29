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

func TestStepsFromProgress(t *testing.T) {
	at := time.Date(2026, 11, 26, 12, 55, 0, 0, time.UTC)
	ev := []protocol.Progress{
		{Seq: 1, At: at, Kind: protocol.ProgressPartStart, Part: "winget"},
		{Seq: 2, At: at, Kind: protocol.ProgressInventory, Detail: "7 Einträge, 2 Updates, 1 nicht aktualisierbar"},
		{Seq: 3, At: at, Kind: protocol.ProgressPkgStart, Package: "7zip.7zip", Name: "7-Zip", From: "26.05", To: "26.06", MaxAttempts: 3},
		{Seq: 4, At: at, Kind: protocol.ProgressPkgDone, Package: "7zip.7zip", Name: "7-Zip", From: "26.05", To: "26.06", Attempt: 1, Outcome: "upgraded"},
		{Seq: 5, At: at, Kind: protocol.ProgressPkgStart, Package: "Notepad++.Notepad++", Name: "Notepad++", MaxAttempts: 3},
		{Seq: 6, At: at, Kind: protocol.ProgressPkgRetry, Package: "Notepad++.Notepad++", Name: "Notepad++", Attempt: 1, MaxAttempts: 3, Error: "download_error", WaitSeconds: 120},
	}
	rows := stepsFromProgress(ev)
	if len(rows) != 4 {
		t.Fatalf("%+v", rows)
	}
	if rows[0].Title != "Programme (winget)" || rows[0].State != "läuft" || rows[1].Title != "Inventar vorher" {
		t.Errorf("Teil und Inventar: %+v", rows[:2])
	}
	if rows[2].State != "aktualisiert" || rows[2].Tone != "t-ok" || rows[2].Detail != "26.05 → 26.06, 1 Versuch" {
		t.Errorf("7-Zip: %+v", rows[2])
	}
	if rows[3].State != "Versuch 2 von 3" || !strings.Contains(rows[3].Detail, "download_error") || rows[3].Until != "2026-11-26T12:57:00Z" {
		t.Errorf("Notepad++: %+v", rows[3])
	}
	ev = append(ev,
		protocol.Progress{Seq: 7, At: at, Kind: protocol.ProgressPkgDone, Package: "Notepad++.Notepad++", Attempt: 3, Outcome: "failed", Error: "download_error"},
		protocol.Progress{Seq: 8, At: at, Kind: protocol.ProgressPartDone, Part: "winget", Outcome: "failed", Error: "package_failed", Detail: "2 Pakete"})
	rows = stepsFromProgress(ev)
	if rows[3].State != "fehlgeschlagen" || rows[3].Until != "" || rows[0].State != "nicht erledigt" || rows[0].Detail != "package_failed: 2 Pakete" {
		t.Errorf("nach dem Ende: %+v", rows)
	}
}

func TestStepsFromResult(t *testing.T) {
	data, _ := json.Marshal(protocol.RunData{Winget: &protocol.PartResult{Status: protocol.PartDone, Detail: "1 Paket: 1 nicht aktualisierbar",
		Packages: []protocol.PackageResult{{ID: "Microsoft.AppInstaller", Name: "App Installer", Outcome: protocol.OutcomeNotUpdatable, FromVersion: "1", ToVersion: "1"}}}})
	rows := stepsFromResult(store.Job{Command: protocol.Command{Name: protocol.CmdRunNow}, Result: string(data)})
	if len(rows) != 2 || rows[0].State != "erledigt" || rows[1].State != "nicht aktualisierbar" || rows[1].Detail != "1" {
		t.Errorf("%+v", rows)
	}
}

func TestRunNowFromBrowser(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.5.0", false)
	a2 := e.enroll("BUERO-02", "0.5.0", false)
	a3 := e.enroll("ALT", "0.5.0", false)
	ctx := context.Background()
	e.st.RevokeAgent(ctx, store.Actor{User: "cli"}, a3, "", e.now)

	body := e.do("GET", "/pcs/"+a1+"/ausfuehren", nil).Body.String()
	if !strings.Contains(body, "Lauf auf 1 PC starten?") || !strings.Contains(body, "BUERO-01") || !strings.Contains(body, `name="teil" value="winget" checked`) {
		t.Fatalf("Bestätigung:\n%s", body)
	}
	if w := e.do("POST", "/pcs/ausfuehren/start", url.Values{"id": {a1}, "teil": {"winget"}}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
	w := e.do("POST", "/pcs/ausfuehren/start", url.Values{"csrf": {csrf}, "id": {a1}, "teil": {"winget"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/pcs/"+a1+"?ok=gestartet" {
		t.Fatalf("Start: %d %s", w.Code, w.Header().Get("Location"))
	}
	jobs, _ := e.st.ListJobs(ctx, a1, 5)
	if len(jobs) != 1 || jobs[0].Command.Name != protocol.CmdRunNow || string(jobs[0].Command.Params) != `{"parts":["winget"]}` ||
		jobs[0].CreatedBy != "d.admin" || jobs[0].Command.ExpiresAt.Sub(jobs[0].Command.IssuedAt) != runNowLifetime {
		t.Fatalf("Auftrag: %+v", jobs)
	}
	if w := e.do("POST", "/pcs/ausfuehren/start", url.Values{"csrf": {csrf}, "id": {a1}, "teil": {"wsus"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unbekannter Teil: %d", w.Code)
	}

	// Sammelstart aus der Liste: gesperrter PC fällt heraus, offener Lauf
	// wird übersprungen.
	body = e.do("POST", "/pcs/ausfuehren", url.Values{"csrf": {csrf}, "id": {a1, a2, a3}, "zurueck": {"/pcs"}}).Body.String()
	if !strings.Contains(body, "Lauf auf 2 PCs starten?") || !strings.Contains(body, "ALT (gesperrt)") || !strings.Contains(body, "Lauf schon offen") {
		t.Errorf("Sammelbestätigung:\n%s", body)
	}
	w = e.do("POST", "/pcs/ausfuehren/start", url.Values{"csrf": {csrf}, "id": {a1, a2, a3}, "teil": {"winget"}, "zurueck": {"/pcs"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || loc != "/pcs?ok=gestartet-1-1" {
		t.Fatalf("Sammelstart: %d %s", w.Code, loc)
	}
	if body := e.do("GET", loc, nil).Body.String(); !strings.Contains(body, "Lauf auf 1 PC gestartet. 1 PC übersprungen") {
		t.Error("Meldung nach dem Sammelstart fehlt")
	}

	// Inventar anfordern, zweimal ergibt einen Auftrag.
	e.do("POST", "/pcs/"+a2+"/inventar", url.Values{"csrf": {csrf}})
	e.do("POST", "/pcs/"+a2+"/inventar", url.Values{"csrf": {csrf}})
	jobs, _ = e.st.ListJobs(ctx, a2, 5)
	scans := 0
	for _, j := range jobs {
		if j.Command.Name == protocol.CmdInventoryScan {
			scans++
		}
	}
	if scans != 1 {
		t.Errorf("%d Inventaraufträge", scans)
	}

	// Live: Fortschritt erscheint auf der Seite und im Ereignisstrom.
	runID := ""
	jobs, _ = e.st.ListJobs(ctx, a1, 5)
	for _, j := range jobs {
		if j.Command.Name == protocol.CmdRunNow {
			runID = j.Command.ID
		}
	}
	e.srv.Live.AddProgress(a1, protocol.Progress{CommandID: runID, Seq: 1, At: time.Now(), Kind: protocol.ProgressPkgStart,
		Package: "7zip.7zip", Name: "7-Zip <i>x</i>", From: "26.05", To: "26.06", MaxAttempts: 3})
	body = e.do("GET", "/pcs/"+a1, nil).Body.String()
	if !strings.Contains(body, "7-Zip &lt;i&gt;x&lt;/i&gt;") || !strings.Contains(body, `data-src="/pcs/`+a1+`/live"`) || !strings.Contains(body, "wartet auf den PC") {
		t.Errorf("Live auf der Seite:\n%s", body)
	}

	r := httptest.NewRequest("GET", "https://winfleet.test/pcs/"+a1+"/live", nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: e.jar})
	rctx, cancel := context.WithTimeout(r.Context(), 300*time.Millisecond)
	defer cancel()
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r.WithContext(rctx))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type %s", ct)
	}
	line := ""
	for _, l := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(l, "data: ") {
			line = strings.TrimPrefix(l, "data: ")
			break
		}
	}
	var v liveView
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		t.Fatalf("%v: %q", err, rec.Body.String())
	}
	if !v.Active || v.Job == nil || v.Job.ID != runID || len(v.Steps) != 1 || v.Steps[0].Title != "7-Zip <i>x</i>" || v.Steps[0].State != "läuft" {
		t.Errorf("Live-Daten: %+v", v)
	}
	// Ohne Anmeldung kein Strom.
	r = httptest.NewRequest("GET", "https://winfleet.test/pcs/"+a1+"/live", nil)
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Errorf("Live ohne Anmeldung: %d", rec.Code)
	}
}

// Windows Update und Defender lassen sich von der Übersicht für alle PCs
// starten: erst Bestätigung mit Namen und Anzahl, gesperrte PCs fehlen,
// offene Aufträge werden übersprungen.
func TestBulkFromOverview(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.5.0", false)
	a2 := e.enroll("BUERO-02", "0.5.0", false)
	a3 := e.enroll("ALT", "0.5.0", false)
	ctx := context.Background()
	e.st.RevokeAgent(ctx, store.Actor{User: "cli"}, a3, "", e.now)

	body := e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, `href="/pcs/alle/windows-update"`) || !strings.Contains(body, `href="/pcs/alle/defender"`) {
		t.Fatalf("Knöpfe auf der Übersicht fehlen:\n%s", body)
	}
	if body := e.do("GET", "/pcs", nil).Body.String(); strings.Contains(body, "/pcs/alle/") {
		t.Error("Knöpfe für alle gehören nur auf die Übersicht")
	}

	// Windows Update: Lauf-Bestätigung mit nur wu vorgewählt.
	body = e.do("GET", "/pcs/alle/windows-update", nil).Body.String()
	if !strings.Contains(body, "Lauf auf 2 PCs starten?") || strings.Contains(body, "ALT") ||
		!strings.Contains(body, `value="wu" checked`) || strings.Contains(body, `value="winget" checked`) || strings.Contains(body, `value="reboot" checked`) {
		t.Fatalf("WU-Bestätigung:\n%s", body)
	}

	// Defender: eigener Auftrag, ein offener wird übersprungen.
	e.do("POST", "/pcs/"+a1+"/defender", url.Values{"csrf": {csrf}})
	body = e.do("GET", "/pcs/alle/defender", nil).Body.String()
	if !strings.Contains(body, "Defender-Update auf 2 PCs starten?") || !strings.Contains(body, "BUERO-02") || strings.Contains(body, "ALT") ||
		!strings.Contains(body, "Defender-Update schon offen") || strings.Contains(body, `name="teil"`) || !strings.Contains(body, `action="/pcs/alle/defender"`) {
		t.Fatalf("Defender-Bestätigung:\n%s", body)
	}
	if w := e.do("POST", "/pcs/alle/defender", url.Values{"id": {a1, a2}}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
	w := e.do("POST", "/pcs/alle/defender", url.Values{"csrf": {csrf}, "id": {a1, a2, a3}, "zurueck": {"/"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || loc != "/?ok=defender-1-1" {
		t.Fatalf("Defender-Start: %d %s", w.Code, loc)
	}
	if body := e.do("GET", loc, nil).Body.String(); !strings.Contains(body, "Defender-Update auf 1 PC gestartet. 1 PC übersprungen, weil dort schon ein Defender-Update offen ist.") {
		t.Error("Meldung nach dem Defender-Start fehlt")
	}
	for id, want := range map[string]int{a1: 1, a2: 1, a3: 0} {
		jobs, _ := e.st.ListJobs(ctx, id, 5)
		n := 0
		for _, j := range jobs {
			if j.Command.Name == protocol.CmdDefenderUpdate {
				n++
				if j.Command.ExpiresAt.Sub(j.Command.IssuedAt) != defenderLifetime {
					t.Errorf("Laufzeit %v", j.Command.ExpiresAt.Sub(j.Command.IssuedAt))
				}
			}
		}
		if n != want {
			t.Errorf("PC %s: %d Defender-Aufträge, erwartet %d", id, n, want)
		}
	}
}

// Nicht verwaltete Einträge lassen sich im Inventar ausblenden; die Zahlen
// bleiben. Der Knopf „Ausnahme hinzufügen“ wählt den PC als Bereich vor.
func TestInventoryHideUnmanaged(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.5.0", false)
	ctx := context.Background()
	if _, err := e.st.SaveInventory(ctx, a1, protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		{ID: "Mozilla.Firefox", Name: "Firefox", Source: "winget", InstalledVersion: "140"},
		{ID: "ARP\\Machine\\X64\\Fachanwendung", Name: "Fachanwendung", Source: "arp", InstalledVersion: "1.0"},
	}}); err != nil {
		t.Fatal(err)
	}
	body := e.do("GET", "/pcs/"+a1, nil).Body.String()
	if !strings.Contains(body, ">Fachanwendung<") || !strings.Contains(body, `href="/pcs/`+a1+`?verwaltet=1#inv"`) {
		t.Fatalf("ohne Filter:\n%s", body)
	}
	if !strings.Contains(body, `href="/ausnahmen?bereich=pc:`+a1+`#new" class="btn small-btn"`) {
		t.Error("Knopf Ausnahme hinzufügen fehlt")
	}
	body = e.do("GET", "/pcs/"+a1+"?verwaltet=1", nil).Body.String()
	if strings.Contains(body, ">Fachanwendung<") || !strings.Contains(body, ">Firefox<") || !strings.Contains(body, "1 nicht verwaltet (ausgeblendet)") ||
		!strings.Contains(body, "Nicht verwaltete zeigen (1)") {
		t.Errorf("mit Filter:\n%s", body)
	}
	body = e.do("GET", "/ausnahmen?bereich=pc:"+a1, nil).Body.String()
	if !strings.Contains(body, `value="pc:`+a1+`" selected`) || strings.Contains(body, `value="global" selected`) {
		t.Errorf("Bereich nicht vorgewählt:\n%s", body)
	}
}
