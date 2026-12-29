package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestReports(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.loggedIn()
	a := e.enroll("EMPFANG-01", "0.5.0", false)
	ctx := context.Background()
	id, err := fakeAgents{e.st}.Enqueue(ctx, store.Actor{User: "d.admin"}, a, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	data, _ := json.Marshal(protocol.RunData{Winget: &protocol.PartResult{Status: "failed", Error: "package_failed", Detail: "3 Pakete: 1 aktualisiert",
		Packages: []protocol.PackageResult{
			{ID: "7zip.7zip", Name: "7-Zip", Outcome: "upgraded", FromVersion: "26.05.00.0", ToVersion: "26.06.00.0", Attempts: 1, Status: "Ok"},
			{ID: "Microsoft.AppInstaller", Name: "App Installer", Outcome: "not_updatable", FromVersion: "1.29.379.0", ToVersion: "1.29.379.0"},
			{ID: "Notepad++.Notepad++", Name: `<script>alert(1)</script>`, Outcome: "failed", FromVersion: "8.9.1", ToVersion: "8.9.1",
				Attempts: 3, Status: "DownloadError", HResult: -2147012889, Error: "download_error"},
		}}})
	if err := e.st.SaveResult(ctx, a, protocol.Result{CommandID: id, Status: protocol.AckFailed, Error: "package_failed",
		Detail: "winget: 3 Pakete", StartedAt: start, FinishedAt: start.Add(4*time.Minute + 22*time.Second), Data: data}); err != nil {
		t.Fatal(err)
	}
	e.st.SetRunTimeline(ctx, id, []protocol.Progress{
		{CommandID: id, Seq: 1, At: start.Add(time.Second), Kind: protocol.ProgressPkgRetry, Package: "Notepad++.Notepad++", Name: "Notepad++", Attempt: 1, MaxAttempts: 3, Error: "download_error", WaitSeconds: 120},
	})

	body := e.do("GET", "/laeufe", nil).Body.String()
	if !strings.Contains(body, "EMPFANG-01") || !strings.Contains(body, "1 aktualisiert, 1 fehlgeschlagen, 1 nicht aktualisierbar") ||
		!strings.Contains(body, "„Jetzt ausführen“ von d.admin") {
		t.Errorf("Liste:\n%s", body)
	}

	w := e.do("GET", "/laeufe/"+id, nil)
	body = w.Body.String()
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt; konnte nicht aktualisiert oder installiert werden.",
		"HRESULT 0x80072EE7", "4 min 22 s", "Kein Fehler des Laufs", "neuer Versuch in 2 min 0 s",
		`href="/static/report.css"`, "/laeufe/" + id + "/bericht.html",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Bericht ohne %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("Paketname nicht maskiert")
	}
	// Fehlgeschlagene Pakete zuerst.
	if f, u := strings.Index(body, "download_error</div>"), strings.Index(body, "26.05.00.0 → 26.06.00.0"); f < 0 || u < 0 || f > u {
		t.Errorf("Reihenfolge: %d %d", f, u)
	}

	w = e.do("GET", "/laeufe/"+id+"/bericht.html", nil)
	body = w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="winfleet-bericht-empfang-01-`) {
		t.Fatalf("Download: %d %v", w.Code, w.Header())
	}
	if !strings.Contains(body, "<style>") || !strings.Contains(body, ".report {") || strings.Contains(body, "/static/") ||
		strings.Contains(body, "<script") || strings.Contains(body, "Abmelden") {
		t.Errorf("Datei nicht eigenständig:\n%s", body)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error("CSP der Datei")
	}

	if w := e.do("GET", "/laeufe/gibtsnicht", nil); w.Code != http.StatusNotFound {
		t.Errorf("unbekannter Lauf: %d", w.Code)
	}
	// Verweise von Übersicht und PC-Seite.
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, `href="/laeufe/`+id+`"`) {
		t.Error("Übersicht ohne Verweis auf den Bericht")
	}
	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); !strings.Contains(body, "Letzte Läufe") || !strings.Contains(body, `href="/laeufe/`+id+`"`) {
		t.Error("PC-Seite ohne Lauf")
	}
	// Ohne Anmeldung kein Bericht.
	e.jar = ""
	if w := e.do("GET", "/laeufe/"+id+"/bericht.html", nil); w.Code != http.StatusSeeOther {
		t.Errorf("Download ohne Anmeldung: %d", w.Code)
	}
}

func TestBuildReportSummary(t *testing.T) {
	now := time.Now()
	r := store.Run{Status: "done", FinishedAt: now}
	if d := buildReport(r, nil, now); d.Summary != "Es gab nichts zu aktualisieren." || d.StatusText != "erfolgreich" {
		t.Errorf("%+v", d)
	}
	items := []store.RunItem{{PackageResult: protocol.PackageResult{ID: "A.B", Outcome: "failed"}}, {PackageResult: protocol.PackageResult{ID: "C.D", Name: "Cee", Outcome: "timeout"}}}
	if d := buildReport(store.Run{Status: "failed", FinishedAt: now}, items, now); d.Summary != "2 Pakete oder Updates sind nicht erledigt: A.B, Cee." {
		t.Errorf("%q", d.Summary)
	}
	r = store.Run{Status: "failed", FinishedAt: now, Error: "interrupted"}
	if d := buildReport(r, nil, now); !strings.Contains(d.Summary, "interrupted") {
		t.Errorf("%q", d.Summary)
	}
	r.Parts = map[string]store.PartSummary{"wu": {Status: "failed", Error: "not_implemented"}}
	if d := buildReport(r, nil, now); len(d.Parts) != 1 || d.Parts[0].State != "noch nicht umgesetzt" {
		t.Errorf("%+v", d.Parts)
	}
}

func TestScheduledReportWithWU(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a := e.enroll("BUERO-01", "0.6.0", false)
	ctx := context.Background()
	start := time.Now().UTC().Truncate(time.Second)
	win := start.Add(-24 * time.Hour)
	data, _ := json.Marshal(protocol.RunData{
		Schedule: &protocol.ScheduleInfo{Kind: protocol.RunKindCatchUp, Window: win, Deferrals: 3, ForcedRun: true},
		WU: &protocol.PartResult{Status: "done", Detail: "3 Updates: 1 installiert, 2 übersprungen", Packages: []protocol.PackageResult{
			{ID: "KB5070002", Name: "Kumulatives Update", Outcome: "installed", RebootRequired: true, Attempts: 1},
			{ID: "KB5054156", Name: "Windows 11, version 25H2", Outcome: "skipped", Reason: "feature_update"},
			{ID: "update:55555555", Name: "Intel Display", Outcome: "skipped", Reason: "driver"},
		}},
		Reboot: &protocol.PartResult{Status: "done", Detail: "neu gestartet um 19:05", Reboot: &protocol.RebootData{State: "rebooted", Rule: "when_no_user"}},
	})
	id := protocol.NewID()
	if err := e.st.SaveScheduledResult(ctx, a, protocol.Result{CommandID: id, Status: protocol.AckDone, StartedAt: start, FinishedAt: start.Add(20 * time.Minute),
		Data: data, Trigger: protocol.TriggerSchedule}); err != nil {
		t.Fatal(err)
	}
	body := e.do("GET", "/laeufe/"+id, nil).Body.String()
	for _, want := range []string{"Zeitplan, nachgeholt", "trotz Anmeldung nach 3 Verschiebungen", "Windows Update", "Funktionsupdate: nie automatisch.",
		"Treiber: nie automatisch.", "wirksam nach dem Neustart", "neu gestartet um 19:05", "installiert"} {
		if !strings.Contains(body, want) {
			t.Errorf("Bericht ohne %q", want)
		}
	}
}
