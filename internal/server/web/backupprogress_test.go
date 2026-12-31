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
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func wantAll(t *testing.T, where, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("%s ohne %q", where, w)
		}
	}
}

// E35: Laufende Sicherungen in Übersicht, PC-Liste und PC-Detail.
func TestActiveBackupsShown(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.10.1", false)
	a2 := e.enroll("LAGER-01", "0.10.0", true) // Neustart steht aus
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "Laufende Sicherungen</h2>") || !strings.Contains(body, `<div id="sicherungen" data-live>`) {
		t.Fatal("ohne laufende Sicherung: Kasten zu sehen oder Hülle fehlt")
	}
	var active []backuprun.ActiveRun
	e.srv.BackupActive = func() []backuprun.ActiveRun { return active }
	active = []backuprun.ActiveRun{
		{ID: strings.Repeat("a", 32), AgentID: a1, Trigger: "schedule", StartedAt: e.now.Add(-70 * time.Minute), First: true, Before: 80e9, Reported: true,
			BackupProgress: protocol.BackupProgress{Phase: protocol.BackupPhaseFiles, Volume: "D:", Total: protocol.BackupCount{Files: 9, Bytes: 210e9}, Done: protocol.BackupCount{Files: 5, Bytes: 120e9}},
			Goal:           210e9, Uploaded: 20e9, ReadRate: 48e6, UploadRate: 12e6, Remaining: 31 * time.Minute},
		{ID: strings.Repeat("b", 32), AgentID: a2, Trigger: protocol.BackupTriggerNow, StartedAt: e.now, Uploaded: 3e9},
	}
	body := e.do("GET", "/", nil).Body.String()
	wantAll(t, "Übersicht", body, "Laufende Sicherungen</h2>", `/pcs/`+a1+`#sicherung`, "erste Sicherung", "57 % · 120,0 GB von 210,0 GB geprüft",
		`width="57"`, "Laufwerk D:", "5 von 9 Dateien", "liest 48,0 MB/s", "lädt 12,0 MB/s hoch", "bisher insgesamt 100,0 GB hochgeladen", "noch etwa 31 min",
		"3,0 GB hochgeladen", "Jetzt sichern", "erst ab Agent 0.10.1", "Sicherung läuft</span>")
	if n := strings.Count(body, "Sicherung läuft</span>"); n != 1 {
		t.Errorf("„Sicherung läuft“ %d-mal, der ausstehende Neustart geht vor", n)
	}
	body = e.do("GET", "/pcs/"+a1, nil).Body.String()
	wantAll(t, "PC-Seite", body, "57 % · 120,0 GB von 210,0 GB geprüft")
	if strings.Contains(body, "3,0 GB hochgeladen") {
		t.Error("PC-Seite zeigt die Sicherung eines anderen PCs")
	}
	// Ein neuer Agent hat vor der ersten Meldung nur noch nichts gesagt.
	active = append(active, backuprun.ActiveRun{ID: strings.Repeat("c", 32), AgentID: a1, StartedAt: e.now})
	if body := e.do("GET", "/pcs/"+a1, nil).Body.String(); !strings.Contains(body, "bereitet vor") || strings.Contains(body, "erst ab Agent") {
		t.Error("neuer Agent vor der ersten Meldung")
	}
	active = active[:2]
	if strings.Contains(e.do("GET", "/", nil).Body.String(), "von Defender ausgenommen") {
		t.Error("Defender-Ausnahme angezeigt, obwohl es keine gibt")
	}
	active[0].DefenderExclusion = true
	wantAll(t, "Defender-Ausnahme", e.do("GET", "/", nil).Body.String(), "bis zum Ende des Laufs von Defender ausgenommen")
	active[0].Goal, active[0].Estimated, active[0].First = 100e9, true, false
	wantAll(t, "Schätzung", e.do("GET", "/", nil).Body.String(), "etwa 99 % · 120,0 GB von etwa 100,0 GB")
}

// E38: Abbrechen nur bei laufendem Lauf und passendem Agent, mit Rückfrage,
// genau ein Auftrag je Lauf, danach „wird abgebrochen“.
func TestBackupCancel(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = clockAgents{fakeAgents{e.st}, &e.now}
	a, old := e.enroll("BUERO-01", "0.10.2", false), e.enroll("LAGER-01", "0.10.1", false)
	run, oldRun := strings.Repeat("a", 32), strings.Repeat("b", 32)
	active := []backuprun.ActiveRun{{ID: run, AgentID: a, StartedAt: e.now, First: true, Uploaded: 3e9}, {ID: oldRun, AgentID: old, StartedAt: e.now, Uploaded: 2e9}}
	e.srv.BackupActive = func() []backuprun.ActiveRun { return active }
	link := "/pcs/" + a + "/sicherung/lauf/" + run + "/abbrechen"
	for _, p := range []string{"/", "/pcs/" + a} {
		body := e.do("GET", p, nil).Body.String()
		wantAll(t, p, body, `href="`+link+`"`)
		if strings.Contains(body, oldRun+"/abbrechen") || strings.Contains(body, "wird abgebrochen") {
			t.Errorf("%s: Knopf beim alten Agent oder schon abgebrochen", p)
		}
	}
	wantAll(t, "Rückfrage", e.do("GET", link, nil).Body.String(), "BUERO-01", "erste Sicherung", "noch keinen Stand", "Weiter sichern", `action="`+link+`"`)
	jobs := func(id string) (out []store.Job) {
		t.Helper()
		all, err := e.st.ListJobs(ctx, id, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range all {
			if j.Command.Name == protocol.CmdBackupCancel {
				out = append(out, j)
			}
		}
		return out
	}
	form := url.Values{"csrf": {csrf}}
	for name, p := range map[string]string{
		"alter Agent":  "/pcs/" + old + "/sicherung/lauf/" + oldRun + "/abbrechen",
		"fremder Lauf": "/pcs/" + a + "/sicherung/lauf/" + oldRun + "/abbrechen",
		"kein Lauf":    "/pcs/" + a + "/sicherung/lauf/" + strings.Repeat("c", 32) + "/abbrechen",
	} {
		if w := e.do("POST", p, form); w.Code != http.StatusConflict {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := e.do("POST", link, url.Values{}); w.Code == http.StatusSeeOther {
		t.Error("Abbruch ohne CSRF-Token")
	}
	if n := len(jobs(a)) + len(jobs(old)); n != 0 {
		t.Fatalf("%d Aufträge vor dem Abbruch", n)
	}
	for range 2 {
		if w := e.do("POST", link, form); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "sicherung-abbrechen") {
			t.Fatalf("Abbruch: %d %s", w.Code, w.Header().Get("Location"))
		}
	}
	js := jobs(a)
	if len(js) != 1 || string(js[0].Command.Params) != `{"run":"`+run+`"}` {
		t.Fatalf("Aufträge %+v", js)
	}
	for _, p := range []string{"/", "/pcs/" + a} {
		body := e.do("GET", p, nil).Body.String()
		wantAll(t, p, body, "wird abgebrochen")
		if strings.Contains(body, link) {
			t.Errorf("%s: Knopf trotz Abbruch", p)
		}
	}
	// Erledigt: noch kurz „wird abgebrochen“, danach ist ein neuer Versuch möglich.
	if err := e.st.SaveResult(ctx, a, protocol.Result{CommandID: js[0].Command.ID, Status: protocol.AckDone, StartedAt: e.now, FinishedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "nach dem Ergebnis", e.do("GET", "/pcs/"+a, nil).Body.String(), "wird abgebrochen")
	e.now = e.now.Add(6 * time.Minute)
	wantAll(t, "später", e.do("GET", "/pcs/"+a, nil).Body.String(), link)
	// Der Grund steht im Lauf.
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: run, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EndBackupRun(ctx, run, store.BackupAborted, "cancelled", "", e.now); err != nil {
		t.Fatal(err)
	}
	active = nil
	wantAll(t, "Lauf", e.do("GET", "/pcs/"+a+"/sicherung/lauf/"+run, nil).Body.String(), "im Webinterface abgebrochen")
}

// E35: Seite eines Laufs mit und ohne Bericht.
func TestBackupRunPage(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.1", false)
	other := e.enroll("LAGER-01", "0.10.1", false)
	id, bare := strings.Repeat("1", 32), strings.Repeat("2", 32)
	start := func(id string) {
		t.Helper()
		if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: id, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-2 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.AddBackupUpload(ctx, id, 1, 36e9, 30e9); err != nil {
			t.Fatal(err)
		}
	}
	start(id)
	e.srv.BackupActive = func() []backuprun.ActiveRun {
		return []backuprun.ActiveRun{{ID: id, AgentID: a, StartedAt: e.now, Uploaded: 36e9}}
	}
	body := e.do("GET", "/pcs/"+a+"/sicherung/lauf/"+id, nil).Body.String()
	wantAll(t, "laufender Lauf", body, "36,0 GB hochgeladen", "kommt am Ende des Laufs")
	e.srv.BackupActive = nil
	rep := protocol.BackupReport{Kind: protocol.BackupKindWindow, Seconds: 3600, DefenderExclusion: true,
		Saved: protocol.BackupCount{Files: 1000, Bytes: 360e9}, Read: protocol.BackupCount{Files: 100, Bytes: 180e9}, Reused: protocol.BackupCount{Files: 900, Bytes: 180e9},
		Top:          []protocol.BackupGrowth{{Path: `C:\<b>\gross.bin`, Size: 5e9, Uploaded: 4e9}},
		SkippedTotal: 2, Skipped: []protocol.BackupSkipped{{Path: `C:\geheim.txt`, Reason: protocol.SkipEFS, Size: 1000}},
		Excluded: []protocol.BackupExcluded{{Source: protocol.SourceMicrosoft, Label: "leer.tmp"}, {Source: protocol.SourceRule, Label: "*.iso"},
			{Source: protocol.SourceFixed, Label: `C:\Windows`}}}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetBackupReport(ctx, id, raw); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EndBackupRun(ctx, id, store.BackupAborted, "window_end", "", e.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	start(bare)
	if err := e.st.EndBackupRun(ctx, bare, store.BackupAborted, "lost", "", e.now); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", "/pcs/"+a+"/sicherung/lauf/"+id, nil).Body.String()
	wantAll(t, "Lauf", body, "360,0 GB in 1000 Dateien", "bis zum Abbruch", "50,0 MB/s", "10,0 MB/s", "324,0 GB (90 %)", `C:\&lt;b&gt;\gross.bin`,
		"mit EFS verschlüsselt", "Gezeigt sind die ersten 1", "*.iso", "Fenster zu Ende", "Echtzeitschutz von Defender",
		`<td class="mono wrap">C:\Windows</td><td>fest</td><td class="right muted" colspan="2">nicht gezählt</td>`)
	if strings.Count(body, "nicht gezählt") != 1 {
		t.Error("Regel ohne Treffer als nicht gezählt gezeigt")
	}
	if strings.Contains(body, "leer.tmp") {
		t.Error("Ausschluss ohne Treffer gezeigt")
	}
	wantAll(t, "Lauf ohne Bericht", e.do("GET", "/pcs/"+a+"/sicherung/lauf/"+bare, nil).Body.String(), "keinen Bericht", "36,0 GB")
	wantAll(t, "Tabelle der Läufe", e.do("GET", "/pcs/"+a, nil).Body.String(), "/sicherung/lauf/"+id, "50,0 MB/s", "180,0 GB")
	for _, p := range []string{"/pcs/" + other + "/sicherung/lauf/" + id, "/pcs/" + a + "/sicherung/lauf/" + strings.Repeat("9", 32)} {
		if w := e.do("GET", p, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

// E36: Offene Updates über alle PCs, ohne Ausnahmen, mit Vorwahl des Teils.
func TestOpenUpdatesPage(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a1 := e.enroll("BUERO-01", "0.10.0", false)
	a2 := e.enroll("LAGER-01", "0.10.0", false)
	a3 := e.enroll("ALT-01", "0.10.0", false) // hat nie gesucht
	wu := protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now, Updates: []protocol.PendingUpdate{
		{ID: "KB5000001", KBs: []string{"KB5000001"}, Title: "Kumulatives <i>Update"},
		{ID: "KB5000002", KBs: []string{"KB5000002"}, Title: "Ausgenommenes Update"},
		{ID: "KB5000003", KBs: []string{"KB5000003"}, Title: "Funktionsupdate 27H2", Skipped: "feature_update"},
	}}
	pkg := func(installed, available string) protocol.Inventory {
		return protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
			{ID: "7zip.7zip", Name: "7-Zip", Source: "winget", InstalledVersion: installed, AvailableVersion: available, UpdateAvailable: true, InstallerType: "msi"},
			{ID: "Gesperrt.App", Name: "Gesperrte App", Source: "winget", InstalledVersion: "1", AvailableVersion: "2", UpdateAvailable: true, InstallerType: "exe"},
			{ID: "Microsoft.AppInstaller", Name: "App Installer", Source: "winget", InstalledVersion: "1", AvailableVersion: "2", UpdateAvailable: true, InstallerType: "msix"},
		}}
	}
	for id, inv := range map[string]protocol.Inventory{a1: pkg("26.04", "26.06"), a2: pkg("26.05", "26.06")} {
		if _, err := e.st.SaveUpdateStatus(ctx, id, wu); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.SaveInventory(ctx, id, inv); err != nil {
			t.Fatal(err)
		}
	}
	for kind, target := range map[string]string{protocol.ExclusionKB: "KB5000002", protocol.ExclusionPackage: "Gesperrt.App"} {
		if _, err := e.st.AddExclusion(ctx, store.Actor{User: "cli"}, store.ExclusionRule{Scope: store.ScopeGlobal, Kind: kind, Target: target, Action: "exclude"}, e.now); err != nil {
			t.Fatal(err)
		}
	}
	wantAll(t, "Übersicht", e.do("GET", "/", nil).Body.String(), `href="/offene-updates#windows"`, `href="/offene-updates#programme"`)
	body := e.do("GET", "/offene-updates", nil).Body.String()
	wantAll(t, "Offene Updates", body, "Kumulatives &lt;i&gt;Update", "KB5000001", "Windows Update auf diesen 2 PCs", "7-Zip", "(26.04)", "(26.05)", "26.06",
		"Programme auf diesen 2 PCs aktualisieren", `name="vorwahl" value="wu"`, "Dazu 2 durch", "Funktionsupdate 27H2", "<h3>Optional</h3>", "auswählbar ab Agent 0.11.0", "ohne aktuelle Suche", `/pcs/`+a3+`">ALT-01`)
	for _, no := range []string{"Ausgenommenes Update", `name="update"`, "Gesperrte App", "App Installer"} {
		if strings.Contains(body, no) {
			t.Errorf("Offene Updates zeigt %q", no)
		}
	}
	confirm := func(sel string) string {
		return e.do("POST", "/pcs/ausfuehren", url.Values{"csrf": {csrf}, "id": {a1, a2}, "zurueck": {"/offene-updates"}, "vorwahl": {sel}}).Body.String()
	}
	checked := func(body, part string) bool {
		i := strings.Index(body, `value="`+part+`"`)
		if i < 0 {
			t.Fatalf("Bestätigung ohne Teil %s:\n%s", part, body)
		}
		return strings.Contains(body[i:i+strings.Index(body[i:], ">")], "checked")
	}
	if b := confirm("wu"); !checked(b, "wu") || checked(b, "winget") || !strings.Contains(b, "LAGER-01") {
		t.Error("Vorwahl Windows Update")
	}
	if b := confirm("winget"); checked(b, "wu") || !checked(b, "winget") {
		t.Error("Vorwahl Programme")
	}
	if b := confirm("quatsch"); !checked(b, "wu") || !checked(b, "winget") {
		t.Error("unbekannte Vorwahl ändert die Vorgabe")
	}
	if jobs, _ := e.st.ListJobs(ctx, a1, 5); len(jobs) != 0 {
		t.Errorf("Bestätigung legt schon Aufträge an: %+v", jobs)
	}
}
