package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// backupForm liefert ein Formular, das alles erbt, mit den Werten aus kv.
func backupFormValues(csrf string, kv ...string) url.Values {
	f := url.Values{"csrf": {csrf}}
	for _, k := range []string{policy.KeyBackupEnabled, policy.KeyBackupWindows, policy.KeyBackupCatchUp, policy.KeyBackupSystemDirs,
		policy.KeyBackupBandwidth, policy.KeyBackupHyperV, policy.KeyBackupMetered, policy.KeyBackupFullRead, policy.KeyBackupDefender, policy.KeyBackupOverdue,
		policy.KeyBackupKeepDays, policy.KeyBackupKeepMonths} {
		f.Set("erben_"+k, "1")
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if strings.HasPrefix(kv[i], "-erben_") {
			f.Del(kv[i][1:])
			continue
		}
		f.Add(kv[i], kv[i+1])
	}
	return f
}

func TestBackupSettings(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	old := e.enroll("ALT-02", "0.9.6", false)
	gid, _ := e.st.CreateGroup(ctx, store.Actor{User: "cli"}, "Buero", e.now)
	e.st.SetAgentGroup(ctx, store.Actor{User: "cli"}, []string{a}, gid, e.now)
	gidS := itoa(gid)

	body := e.do("GET", "/einstellungen/sicherung", nil).Body.String()
	if !strings.Contains(body, "aus (Standard)") || !strings.Contains(body, "erbt alles") || strings.Contains(body, "BUERO-01") || !strings.Contains(body, `href="/einstellungen/global/sicherung"`) {
		t.Fatalf("Übersicht:\n%s", body)
	}
	if w := e.do("GET", "/einstellungen/global/sicherung", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Sicherung: Global") {
		t.Fatalf("Seite: %d", w.Code)
	}
	if w := e.do("GET", "/einstellungen/gruppe/999/sicherung", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unbekannte Gruppe: %d", w.Code)
	}

	// Global einschalten: Fenster Mo 22 Uhr, zwei Ausschlüsse, 5 Tage.
	on := backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1",
		"-erben_backup_windows", "", "w0_tag", "1", "w0_beginn", "22:00", "w0_dauer", "120",
		"-erben_backup_overdue_days", "", "ueberfaellig", "5", "regeln", "*.iso\r\nD:\\Spiele\r\n\r\n*.ISO")
	if w := e.do("POST", "/einstellungen/global/sicherung", on); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d %s", w.Code, w.Body.String())
	}
	be, err := policy.BackupForAgent(ctx, e.st, a)
	if err != nil {
		t.Fatal(err)
	}
	if !be.Active() || len(be.Policy.Windows) != 1 || be.Policy.Windows[0].Start != "22:00" || len(be.Policy.Rules) != 2 || be.OverdueDays != 5 {
		t.Fatalf("aufgelöst: %+v", be)
	}
	wantAll(t, "Übersicht nach dem Einschalten", e.do("GET", "/einstellungen/sicherung", nil).Body.String(),
		`<td class="small">eingeschaltet</td>`, "22:00", `<td class="small">2 Regeln</td>`, "Monate mit Stand (Standard)", `<td class="small">nach 5 Tagen</td>`)
	// Die Zeitpläne nennen die Sicherung nicht mehr.
	if body := e.do("GET", "/einstellungen", nil).Body.String(); strings.Contains(body, "eingeschaltet") || strings.Contains(body, "2 Regeln") {
		t.Errorf("Zeitpläne mit Sicherung:\n%s", body)
	}
	// Ungültiger Ausschluss: mit Zeile abgewiesen.
	bad := backupFormValues(csrf, "regeln", "*.iso\nC:/Temp")
	if w := e.do("POST", "/einstellungen/global/sicherung", bad); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Zeile 2") {
		t.Errorf("ungültiger Ausschluss: %d", w.Code)
	}
	// Alter Agent: Hinweis auf der PC-Seite.
	if body := e.do("GET", "/einstellungen/pc/"+old+"/sicherung", nil).Body.String(); !strings.Contains(body, "Agent zu alt: Dieser PC") || !strings.Contains(body, "0.9.6") {
		t.Errorf("alter Agent:\n%s", body)
	}
	if body := e.do("GET", "/einstellungen/pc/"+a+"/sicherung", nil).Body.String(); strings.Contains(body, "Agent zu alt: Dieser PC") ||
		!strings.Contains(body, "<code>*.iso</code> <span class=\"src\">global</span>") {
		t.Errorf("neuer Agent:\n%s", body)
	}

	// Gruppe abschalten braucht das Passwort (I16).
	off := backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "0")
	w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", off)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) || !strings.Contains(w.Body.String(), "Sicherung abschalten") {
		t.Fatalf("Rückfrage: %d %s", w.Code, w.Body.String())
	}
	fields := hidden(w.Body.String())
	if fields["sicherung"] != "0" || fields["erben_backup_windows"] != "1" {
		t.Fatalf("versteckte Felder: %v", fields)
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, a); !be.Enabled {
		t.Fatal("ohne Passwort abgeschaltet")
	}
	resend := url.Values{}
	for k, v := range fields {
		resend.Set(k, v)
	}
	resend.Set("reauth_passwort", "falsch")
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", resend); w.Code != http.StatusUnauthorized {
		t.Fatalf("falsches Passwort: %d", w.Code)
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, a); !be.Enabled {
		t.Fatal("mit falschem Passwort abgeschaltet")
	}
	resend.Set("reauth_passwort", "ein sehr langes Passwort")
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", resend); w.Code != http.StatusSeeOther {
		t.Fatalf("richtiges Passwort: %d %s", w.Code, w.Body.String())
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, a); be.Enabled || be.Origins[policy.KeyBackupEnabled].Label() != "Gruppe Buero" {
		t.Fatalf("nicht abgeschaltet: %+v", be.Origins)
	}
	entries, err := e.st.AuditFor(ctx, []string{"auth.reauth", "login.failure"}, 10)
	if err != nil || len(entries) != 2 || !strings.Contains(entries[0].Detail+entries[1].Detail, "bestätigt per Passwort: Sicherung abschalten (Gruppe Buero)") {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}

	// Innerhalb von 5 Minuten keine erneute Frage, auch nicht für einen
	// Ausschluss auf ein ganzes Laufwerk.
	e.now = e.now.Add(4 * time.Minute)
	broad := backupFormValues(csrf, "regeln", "C:\\")
	if w := e.do("POST", "/einstellungen/pc/"+a+"/sicherung", broad); w.Code != http.StatusSeeOther {
		t.Fatalf("innerhalb von 5 Minuten: %d", w.Code)
	}
	// Danach wieder, für \Users; ein schon vorhandener breiter Ausschluss
	// und harmlose Änderungen fragen nicht.
	e.now = e.now.Add(2 * time.Minute)
	users := backupFormValues(csrf, "regeln", "C:\\\n\\Users")
	if w := e.do("POST", "/einstellungen/pc/"+a+"/sicherung", users); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `Ausschluss \Users`) {
		t.Fatalf("nach 5 Minuten: %d %s", w.Code, w.Body.String())
	}
	same := backupFormValues(csrf, "regeln", "C:\\\n*.tmp")
	if w := e.do("POST", "/einstellungen/pc/"+a+"/sicherung", same); w.Code != http.StatusSeeOther {
		t.Fatalf("ohne neuen breiten Ausschluss: %d", w.Code)
	}
	// Einschalten fragt nie.
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", backupFormValues(csrf)); w.Code != http.StatusSeeOther {
		t.Fatalf("wieder einschalten: %d", w.Code)
	}

	// Aufbewahrung (S10): Verlängern fragt nicht, Verkürzen braucht das
	// Passwort; das Aufräumen nimmt die Regel des PCs, für Unbekannte die
	// globale.
	longer := backupFormValues(csrf, "-erben_backup_retention_days", "", "tage", "60", "-erben_backup_retention_months", "", "monate", "24")
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", longer); w.Code != http.StatusSeeOther {
		t.Fatalf("verlängern: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/einstellungen/pc/"+a+"/sicherung", nil); !strings.Contains(w.Body.String(), "60 Tage mit Stand") {
		t.Errorf("geerbte Aufbewahrung fehlt")
	}
	shorter := backupFormValues(csrf, "-erben_backup_retention_days", "", "tage", "60", "-erben_backup_retention_months", "", "monate", "6")
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS+"/sicherung", shorter); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Aufbewahrung verkürzen") {
		t.Fatalf("verkürzen ohne Rückfrage: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/global/sicherung", backupFormValues(csrf, "-erben_backup_retention_days", "", "tage", "0")); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("0 Tage angenommen: %d", w.Code)
	}
	rules, err := backuprun.RetentionRules(ctx, e.st)
	if err != nil {
		t.Fatal(err)
	}
	rule := rules.Rule
	pcA, _ := backup.ParseID(a)
	pcOld, _ := backup.ParseID(old)
	if r := rule(pcA); r.Daily != 60 || r.Monthly != 24 {
		t.Errorf("Regel der Gruppe: %+v", r)
	}
	if r := rule(pcOld); r != retention.Default {
		t.Errorf("Regel ohne Gruppe: %+v", r)
	}
	if r := rule(backup.ID{1}); r != retention.Default {
		t.Errorf("Regel eines gelöschten PCs: %+v", r)
	}
}

// TestPCBackupSection: Bereich Sicherung im PC-Detail und „Jetzt sichern“.
func TestPCBackupSection(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)

	body := e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, `id="sicherung"`) || !strings.Contains(body, `<span class="badge t-off">aus</span>`) ||
		strings.Contains(body, "/sichern") || !strings.Contains(body, "Noch keine Sicherungsläufe") {
		t.Fatalf("ausgeschaltet:\n%s", body)
	}
	if w := e.do("POST", "/pcs/"+a+"/sichern", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Fatalf("Jetzt sichern ohne Sicherung: %d", w.Code)
	}

	on := backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1")
	if w := e.do("POST", "/einstellungen/global/sicherung", on); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, `action="/pcs/`+a+`/sichern"`) || !strings.Contains(body, "eingeschaltet</span> <span class=\"src\">global</span>") {
		t.Fatalf("eingeschaltet:\n%s", body)
	}
	for range 2 {
		if w := e.do("POST", "/pcs/"+a+"/sichern", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=sicherung") {
			t.Fatalf("Jetzt sichern: %d %s", w.Code, w.Header().Get("Location"))
		}
	}
	jobs, _ := e.st.ListJobs(ctx, a, 10)
	if len(jobs) != 1 || jobs[0].Command.Name != protocol.CmdBackupRun {
		t.Fatalf("Aufträge: %+v", jobs)
	}
	body = e.do("GET", "/pcs/"+a+"?ok=sicherung", nil).Body.String()
	if !strings.Contains(body, "Sicherung angefordert") || !strings.Contains(body, `disabled title="Schon angefordert"`) {
		t.Fatalf("angefordert:\n%s", body)
	}

	// Erste Sicherung über zwei Fenster, noch ohne Stand.
	run := func(id string, at time.Time, upload int64) {
		t.Helper()
		if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: id, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: at}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.AddBackupUpload(ctx, id, 1, upload, upload); err != nil {
			t.Fatal(err)
		}
		if err := e.st.EndBackupRun(ctx, id, store.BackupAborted, "window_end", "", at.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	run(strings.Repeat("1", 32), e.now.Add(-48*time.Hour), 4e9)
	run(strings.Repeat("2", 32), e.now.Add(-24*time.Hour), 3e9)
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, "erste Sicherung bisher insgesamt 7,0 GB hochgeladen") || !strings.Contains(body, "Fenster zu Ende") ||
		!strings.Contains(body, "abgebrochen") {
		t.Fatalf("erste Sicherung:\n%s", body)
	}

	// Stände aus health.json.
	e.srv.Data = t.TempDir()
	pc, _ := backup.ParseID(a)
	h := backuprepo.Health{At: e.now, Damaged: map[string]int{a: 1},
		Stats: repo.Stats{Snapshots: 3, PCs: []repo.PCStats{{PC: pc, Snapshots: 3, Logical: 90e9, Own: 20e9, Shared: 5e9}}}}
	b, _ := json.Marshal(h)
	if err := os.MkdirAll(filepath.Join(e.srv.Data, filepath.Dir(backuprepo.HealthFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.srv.Data, backuprepo.HealthFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, "90,0 GB Daten") || !strings.Contains(body, "nur für diesen PC 20,0 GB") || !strings.Contains(body, "1 beschädigt") {
		t.Fatalf("Stände:\n%s", body)
	}

	// Angehaltener Lauf (I23): Befund, Freigabe, danach kein Befund mehr.
	halted := strings.Repeat("3", 32)
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: halted, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour), LimitBytes: 20e9}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EndBackupRun(ctx, halted, store.BackupHalted, "run_limit", "", e.now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, "Höchstmenge je Lauf erreicht") {
		t.Fatalf("Befund fehlt:\n%s", body)
	}
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, `action="/pcs/`+a+`/sicherung/freigeben"`) || !strings.Contains(body, "Höchstmenge je Lauf erreicht") {
		t.Fatalf("Freigeben fehlt:\n%s", body)
	}
	if w := e.do("POST", "/pcs/"+a+"/sicherung/freigeben", url.Values{"csrf": {csrf}, "lauf": {strings.Repeat("1", 32)}}); w.Code != http.StatusConflict {
		t.Fatalf("Freigabe eines abgebrochenen Laufs: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+e.enroll("ANDERER", "0.10.0", false)+"/sicherung/freigeben", url.Values{"csrf": {csrf}, "lauf": {halted}}); w.Code != http.StatusNotFound {
		t.Fatalf("Lauf eines anderen PCs: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+a+"/sicherung/freigeben", url.Values{"csrf": {csrf}, "lauf": {halted}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Freigabe: %d %s", w.Code, w.Body.String())
	}
	body = e.do("GET", "/pcs/"+a+"?ok=freigegeben", nil).Body.String()
	if !strings.Contains(body, "Lauf freigegeben") || !strings.Contains(body, "von d.admin") || strings.Contains(body, "/sicherung/freigeben") {
		t.Fatalf("nach der Freigabe:\n%s", body)
	}
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "Höchstmenge je Lauf erreicht") {
		t.Fatal("Befund nach der Freigabe")
	}
}

// TestBackupPage: Seite Sicherung mit Zustand, letztem Stand und Status je
// PC.
func TestBackupPage(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	b := e.enroll("LAGER-03", "0.10.0", false)
	e.enroll("ALT-02", "0.9.6", false)
	off := e.enroll("AUS-04", "0.10.0", false)
	cli := store.Actor{User: "cli"}
	if _, err := e.st.SetSettings(ctx, cli, store.ScopeGlobal, "", map[string]json.RawMessage{policy.KeyBackupEnabled: json.RawMessage("true")}, e.now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetSettings(ctx, cli, store.ScopePC, off, map[string]json.RawMessage{policy.KeyBackupEnabled: json.RawMessage("false")}, e.now); err != nil {
		t.Fatal(err)
	}
	// BUERO-01: Stand nach 42 Minuten, danach angehalten.
	start := e.now.Add(-5 * time.Hour)
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: strings.Repeat("1", 32), AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: start}); err != nil {
		t.Fatal(err)
	}
	e.st.AddBackupUpload(ctx, strings.Repeat("1", 32), 1, 38e8, 38e8)
	if err := e.st.FinishBackupRun(ctx, strings.Repeat("1", 32), strings.Repeat("a", 32), strings.Repeat("b", 64), 10, 5e9, start.Add(42*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: strings.Repeat("2", 32), AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	e.st.EndBackupRun(ctx, strings.Repeat("2", 32), store.BackupHalted, "run_limit", "", e.now.Add(-time.Minute))
	// LAGER-03: abgebrochen am Fensterende.
	e.st.StartBackupRun(ctx, store.BackupRun{ID: strings.Repeat("3", 32), AgentID: b, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-2 * time.Hour)})
	e.st.EndBackupRun(ctx, strings.Repeat("3", 32), store.BackupAborted, "window_end", "", e.now.Add(-time.Hour))

	body := e.do("GET", "/sicherung", nil).Body.String()
	for _, want := range []string{`class="on" aria-current="page">Sicherung`, "BUERO-01", "3,8 GB", "42 min", "angehalten, Freigabe nötig",
		"LAGER-03", "abgebrochen: Fenster zu Ende", "ALT-02", "Agent zu alt", "1 PCs ohne Sicherung", "Noch kein Repository"} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite ohne %q", want)
		}
	}
	if strings.Contains(body, "AUS-04") {
		t.Error("ausgeschalteter PC ohne Stände steht in der Tabelle")
	}
	if t.Failed() {
		t.Log(body)
	}
}

// TestBackupKeep: Stand dauerhaft behalten und freigeben (S10, I16).
func TestBackupKeep(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	other := e.enroll("BUERO-02", "0.10.0", false)
	runID, snap := strings.Repeat("1", 32), strings.Repeat("a", 32)
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: runID, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishBackupRun(ctx, runID, snap, strings.Repeat("b", 64), 10, 5e9, e.now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	body := e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, `action="/pcs/`+a+`/sicherung/behalten"`) || strings.Contains(body, "Dauerhaft behalten</h3>") {
		t.Fatalf("vor dem Behalten:\n%s", body)
	}
	keep := url.Values{"csrf": {csrf}, "stand": {snap}, "grund": {"vor der Neuinstallation"}}
	if w := e.do("POST", "/pcs/"+other+"/sicherung/behalten", keep); w.Code != http.StatusNotFound {
		t.Fatalf("Stand eines anderen PCs: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+a+"/sicherung/behalten", url.Values{"csrf": {csrf}, "stand": {snap}, "grund": {"a\nb"}}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Grund mit Zeilenumbruch: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+a+"/sicherung/behalten", keep); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=behalten") {
		t.Fatalf("behalten: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.do("POST", "/pcs/"+a+"/sicherung/behalten", keep); !strings.Contains(w.Header().Get("Location"), "ok=schon-behalten") {
		t.Fatalf("doppelt: %s", w.Header().Get("Location"))
	}
	body = e.do("GET", "/pcs/"+a+"?ok=behalten", nil).Body.String()
	if !strings.Contains(body, "Stand wird dauerhaft behalten") || !strings.Contains(body, `<span class="badge t-run">dauerhaft</span>`) ||
		!strings.Contains(body, "vor der Neuinstallation") {
		t.Fatalf("behalten:\n%s", body)
	}
	rules, err := backuprun.RetentionRules(ctx, e.st)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := backup.ParseID(snap)
	if !rules.Keep(id) || rules.Keep(backup.ID{1}) {
		t.Fatal("Keep beim Aufräumen falsch")
	}

	// Freigeben nur mit Passwort, und nur beim richtigen PC.
	unkeep := url.Values{"csrf": {csrf}, "stand": {snap}}
	if w := e.do("POST", "/pcs/"+other+"/sicherung/nicht-behalten", unkeep); w.Code != http.StatusNotFound {
		t.Fatalf("Freigabe beim anderen PC: %d", w.Code)
	}
	w := e.do("POST", "/pcs/"+a+"/sicherung/nicht-behalten", unkeep)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) || !strings.Contains(w.Body.String(), "dauerhaft behaltenen Stand vom") {
		t.Fatalf("Rückfrage: %d", w.Code)
	}
	unkeep.Set("reauth_passwort", "ein sehr langes Passwort")
	if w := e.do("POST", "/pcs/"+a+"/sicherung/nicht-behalten", unkeep); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=nicht-behalten") {
		t.Fatalf("freigeben: %d %s", w.Code, w.Header().Get("Location"))
	}
	if kept, _ := e.st.KeptSnapshots(ctx, ""); len(kept) != 0 {
		t.Fatalf("noch behalten: %+v", kept)
	}
	entries, err := e.st.AuditFor(ctx, []string{"backup.keep", "backup.unkeep"}, 10)
	if err != nil || len(entries) != 2 || !strings.Contains(entries[1].Detail, "vor der Neuinstallation") {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
}

// TestRuleHits: Treffer der Ausschlüsse aus dem Bericht des letzten Laufs.
func TestRuleHits(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	e.enroll("BUERO-02", "0.10.0", false)
	on := backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1", "regeln", "*.iso\nD:\\Spiele")
	if w := e.do("POST", "/einstellungen/global/sicherung", on); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	if body := e.do("GET", "/einstellungen/global/sicherung", nil).Body.String(); !strings.Contains(body, "Noch kein Lauf mit Bericht bei den 2 PCs") {
		t.Fatalf("ohne Bericht:\n%s", body)
	}
	runID := strings.Repeat("1", 32)
	if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: runID, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rep, _ := json.Marshal(protocol.BackupReport{Excluded: []protocol.BackupExcluded{
		{Source: "fixed", Label: `C:\Windows`, BackupCount: protocol.BackupCount{Files: 100, Bytes: 9e9}},
		{Source: "rule", Label: "*.ISO", BackupCount: protocol.BackupCount{Files: 3, Bytes: 3e9}},
	}})
	if err := e.st.SetBackupReport(ctx, runID, rep); err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishBackupRun(ctx, runID, strings.Repeat("a", 32), strings.Repeat("b", 64), 10, 5e9, e.now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	body := e.do("GET", "/einstellungen/global/sicherung", nil).Body.String()
	if !strings.Contains(body, "von 1 der 2 PCs dieses Bereichs") || !strings.Contains(body, `<td class="right">3 <span class="muted small">auf 1 PCs</span></td><td class="right">3,0 GB</td>`) ||
		!strings.Contains(body, "noch nicht angewendet") || strings.Contains(body, "9,0 GB") {
		t.Fatalf("global:\n%s", body)
	}
	if body := e.do("GET", "/einstellungen/pc/"+a+"/sicherung", nil).Body.String(); !strings.Contains(body, "des PCs.") || !strings.Contains(body, `<td class="right">3</td>`) {
		t.Fatalf("PC:\n%s", body)
	}
}

// E37: Die erste Sicherung läuft immer mit Ausnahme bei Defender. Sie bei
// jeder Sicherung zu setzen braucht das Passwort, Abschalten nicht. Agents vor 0.10.1 bekommen das Feld nie.
func TestBackupDefenderSetting(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.1", false)
	old := e.enroll("ALT-02", "0.10.0", false)
	const page = "/einstellungen/global/sicherung"
	wantAll(t, "Seite", e.do("GET", page, nil).Body.String(), "Agent bei Defender ausnehmen",
		`name="defender" value="1" data-key="backup_defender_always" data-geerbt="0"`, "Schadsoftware kann also unbemerkt", "ab Agent 0.10.1")
	before, _ := policy.BackupForAgent(ctx, e.st, old)

	on := backupFormValues(csrf, "-erben_backup_defender_always", "", "defender", "1")
	w := e.do("POST", page, on)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) || !strings.Contains(w.Body.String(), "Defender-Ausnahme bei jeder Sicherung (Global (alle PCs))") {
		t.Fatalf("Rückfrage: %d %s", w.Code, w.Body.String())
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, a); be.Policy.DefenderExclusion != protocol.DefenderFirst {
		t.Fatal("ohne Passwort eingeschaltet")
	}
	resend := url.Values{}
	for k, v := range hidden(w.Body.String()) {
		resend.Set(k, v)
	}
	resend.Set("reauth_passwort", "ein sehr langes Passwort")
	if w := e.do("POST", page, resend); w.Code != http.StatusSeeOther {
		t.Fatalf("mit Passwort: %d %s", w.Code, w.Body.String())
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, a); be.Policy.DefenderExclusion != protocol.DefenderAlways || be.Policy.Validate() != nil {
		t.Fatalf("neuer Agent: %+v", be.Policy)
	}
	be, _ := policy.BackupForAgent(ctx, e.st, old)
	if be.Policy.DefenderExclusion != "" || be.Policy.Version != before.Policy.Version || be.Policy.Validate() != nil {
		t.Fatalf("alter Agent: %+v", be.Policy)
	}
	if raw, _ := json.Marshal(be.Policy); strings.Contains(string(raw), "defender") {
		t.Fatalf("alter Agent bekommt das Feld: %s", raw)
	}
	e.now = e.now.Add(6 * time.Minute) // die Bestätigung gilt nicht mehr
	if w := e.do("POST", page, backupFormValues(csrf, "-erben_backup_defender_always", "", "defender", "0")); w.Code != http.StatusSeeOther {
		t.Fatalf("abschalten: %d %s", w.Code, w.Body.String())
	}
}
