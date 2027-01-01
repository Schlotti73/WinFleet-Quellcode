package web

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// storageRepo richtet im Datenordner ein Repository ein und legt je PC
// einen Stand an.
func storageRepo(t *testing.T, now time.Time, pcs ...backup.ID) (data string, snaps []backup.ID) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	data = filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	_, code, err := backuprepo.Init(data, filepath.Join(base, "repo"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	s, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Index.Close()
	shared := bytes.Repeat([]byte("gemeinsam "), 20000)
	for i, pc := range pcs {
		id := backup.ID{0xee, byte(i + 1)}
		sess := s.NewSession()
		var buf bytes.Buffer
		w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: now})
		if err != nil {
			t.Fatal(err)
		}
		w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"})
		for j, content := range [][]byte{shared, bytes.Repeat([]byte{byte('a' + i)}, 50000)} {
			hs, n, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(content))
			if err != nil {
				t.Fatal(err)
			}
			w.Add(manifest.Entry{ID: uint64(j + 2), Parent: 1, Kind: manifest.File, Name: "d" + string(rune('0'+j)), Size: n, Chunks: hs})
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(ctx, man); err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, id)
	}
	if err := s.DeleteSnapshots(ctx, snaps[len(snaps)-1:], now); err != nil {
		t.Fatal(err)
	}
	if err := backuprepo.UpdateHealth(ctx, data, s, now); err != nil {
		t.Fatal(err)
	}
	return data, snaps
}

func TestStorageNotConfigured(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	e.srv.Data = t.TempDir()
	body := e.do("GET", "/speicher", nil).Body.String()
	if !strings.Contains(body, "Noch kein Repository eingerichtet") || !strings.Contains(body, "backup-repo init") {
		t.Fatalf("ohne Repository:\n%s", body)
	}
}

func TestStoragePage(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	a1, err := backup.ParseID(e.enroll("BUERO-01", "0.9.1", false))
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := backup.ParseID(e.enroll("LAGER-03", "0.9.1", false))
	data, snaps := storageRepo(t, e.now, a1, a2)
	e.srv.Data = data

	body := e.do("GET", "/speicher", nil).Body.String()
	for _, want := range []string{"Daten in allen Ständen", "Deduplizierung", "BUERO-01", "Gelöscht, in der Karenz", "LAGER-03", "Rückgängig", `class="on" aria-current="page">Speicher`, "Nur eine Kopie", "Keine Befunde"} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite ohne %q", want)
		}
	}
	if t.Failed() {
		t.Log(body)
	}

	// Rückgängig, während die Wartung läuft: abgelehnt.
	unlock, err := backuprepo.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf": {csrf}, "id": {snaps[1].String()}}
	if w := e.do("POST", "/speicher/zurueckholen", form); w.Code != http.StatusConflict {
		t.Fatalf("während der Wartung: %d", w.Code)
	}
	unlock()
	if w := e.do("POST", "/speicher/zurueckholen", url.Values{"csrf": {csrf}, "id": {"kein-stand"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("falsche ID: %d", w.Code)
	}
	if w := e.do("POST", "/speicher/zurueckholen", url.Values{"id": {snaps[1].String()}}); w.Code != http.StatusForbidden {
		t.Fatalf("ohne CSRF: %d", w.Code)
	}
	w := e.do("POST", "/speicher/zurueckholen", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/speicher?ok=zurueckgeholt" {
		t.Fatalf("Rückgängig: %d %s", w.Code, w.Header().Get("Location"))
	}
	body = e.do("GET", "/speicher?ok=zurueckgeholt", nil).Body.String()
	if !strings.Contains(body, "Stand zurückgeholt") || !strings.Contains(body, "Kein Stand in der Karenz") {
		t.Fatalf("nach Rückgängig:\n%s", body)
	}
	if w := e.do("POST", "/speicher/zurueckholen", form); w.Code != http.StatusNotFound {
		t.Fatalf("zweites Rückgängig: %d", w.Code)
	}
	entries, err := e.st.AuditFor(context.Background(), []string{"backup-repo.undelete"}, 5)
	if err != nil || len(entries) != 1 || entries[0].Actor != "d.admin" || !strings.Contains(entries[0].Detail, snaps[1].String()) {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
}

func TestStorageFormat(t *testing.T) {
	for n, want := range map[int64]string{0: "0 Byte", 999: "999 Byte", 1500: "1,5 KB", 212_400_000_000: "212,4 GB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, erwartet %q", n, got, want)
		}
	}
	if factor(24_000, 1_000) != "24×" || factor(3_100, 1_000) != "3,1×" || factor(0, 0) != "–" {
		t.Error("factor")
	}
	if percentSaved(1000, 710) != "29 %" {
		t.Error("percentSaved")
	}
}

// TestOverviewBackupIssues: Befunde der Datensicherung stehen unter
// „Braucht Aufmerksamkeit“, mit Verweis auf die Seite Speicher; die
// Übersicht fragt höchstens alle 5 Minuten neu.
func TestOverviewBackupIssues(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a1, _ := backup.ParseID(e.enroll("BUERO-01", "0.9.1", false))
	data, _ := storageRepo(t, e.now, a1)
	e.srv.Data = data
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, ">Datensicherung<") {
		t.Fatal("Befund ohne Problem")
	}
	c, err := backuprepo.LoadConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(c.Path, c.Path+"-weg"); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "falsche Kennung") {
		t.Fatal("Übersicht fragt vor Ablauf der 5 Minuten neu")
	}
	e.now = e.now.Add(6 * time.Minute)
	body := e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, ">Datensicherung<") || !strings.Contains(body, "falsche Kennung") || !strings.Contains(body, `href="/speicher"`) {
		t.Fatalf("Befund fehlt:\n%s", body)
	}
	if body := e.do("GET", "/speicher", nil).Body.String(); !strings.Contains(body, "nicht erreichbar") {
		t.Fatal("Speicher zeigt das Repository als erreichbar")
	}
}

// TestStorageTaskRequest: Aufräumen und Prüfung per Knopf legen eine
// Anforderung für den Dienst an, wecken ihn und stehen im Audit-Log (B4).
func TestStorageTaskRequest(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	data, _ := storageRepo(t, e.now, backup.ID{0x01})
	e.srv.Data = data
	woken := 0
	e.srv.MaintenanceWake = func() { woken++ }

	body := e.do("GET", "/speicher", nil).Body.String()
	buttons := requestButtons()
	if strings.Count(body, `name="aufgabe"`) != buttons {
		t.Fatalf("%d Knöpfe erwartet:\n%s", buttons, body)
	}
	if w := e.do("POST", "/speicher/aufgabe", url.Values{"csrf": {csrf}, "aufgabe": {"wfbak"}}); w.Code != http.StatusBadRequest {
		t.Fatalf(".wfbak: %d", w.Code)
	}
	w := e.do("POST", "/speicher/aufgabe", url.Values{"csrf": {csrf}, "aufgabe": {backuprepo.TaskStructure}})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=angefordert") || woken != 1 {
		t.Fatalf("anfordern: %d %s %d", w.Code, w.Header().Get("Location"), woken)
	}
	w = e.do("POST", "/speicher/aufgabe", url.Values{"csrf": {csrf}, "aufgabe": {backuprepo.TaskStructure}})
	if !strings.Contains(w.Header().Get("Location"), "ok=schon-angefordert") || woken != 1 {
		t.Fatalf("doppelt: %s %d", w.Header().Get("Location"), woken)
	}
	reqs, err := backuprepo.Requests(data)
	if err != nil || reqs[backuprepo.TaskStructure].By != "d.admin" {
		t.Fatalf("Anforderung: %v %v", reqs, err)
	}
	body = e.do("GET", "/speicher?ok=angefordert", nil).Body.String()
	if !strings.Contains(body, "Angefordert. Der Dienst beginnt gleich") || strings.Count(body, `name="aufgabe"`) != buttons-1 ||
		!strings.Contains(body, "backup-repo.request") {
		t.Fatalf("nach dem Anfordern:\n%s", body)
	}
}

// requestButtons ist die Zahl der Aufgaben mit Knopf; die Festplatten
// kommen nur unter Windows dazu.
func requestButtons() int {
	if backuprepo.DisksSupported {
		return 4
	}
	return 3
}

// TestMaintenanceNote: Läuft die Wartung, steht es auf der Übersicht und
// der Seite Speicher, dort auch bei der Aufgabe statt des Knopfs.
func TestMaintenanceNote(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	data, _ := storageRepo(t, e.now, backup.ID{0x01})
	e.srv.Data = data
	const note, running = "Speicher in Wartung", `<span class="badge t-run">läuft</span>`
	get := func(path string) string { return e.do("GET", path, nil).Body.String() }
	idle := func(when string) {
		t.Helper()
		for _, p := range []string{"/", "/speicher"} {
			if b := get(p); strings.Contains(b, note) || strings.Contains(b, running) {
				t.Errorf("%s %s: Hinweis ohne Wartung", when, p)
			}
		}
	}
	idle("ohne Tracker")
	woken := 0
	e.srv.Maintenance = &backuprepo.Tracker{Changed: func() { woken++ }}
	idle("vorher")

	e.srv.Maintenance.Begin(backuprepo.StepOpen, e.now)
	e.srv.Maintenance.Begin(backuprepo.TaskCleanup, e.now.Add(time.Minute))
	for _, p := range []string{"/", "/speicher"} {
		if b := get(p); !strings.Contains(b, note+"</strong> seit "+localTime(e.now)+", gerade: Aufräumen.") {
			t.Errorf("%s ohne Hinweis:\n%s", p, b)
		}
	}
	if b := get("/speicher"); strings.Count(b, running) != 1 || strings.Count(b, `name="aufgabe"`) != requestButtons()-1 {
		t.Errorf("Aufgabe läuft nicht:\n%s", b)
	}
	e.srv.Maintenance.End()
	idle("danach")
	if woken != 3 {
		t.Errorf("offene Seiten %d-mal geweckt statt 3-mal", woken)
	}
}

// TestStorageDeletePC: Sicherungen gesperrter und gelöschter PCs löschen
// (I19), mit Bestätigung und Passwort; aktive PCs nie.
func TestStorageDeletePC(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	active := e.enroll("BUERO-01", "0.10.0", false)
	revoked := e.enroll("LAGER-03", "0.10.0", false)
	if err := e.st.RevokeAgent(ctx, store.Actor{User: "cli"}, revoked, "Test", e.now); err != nil {
		t.Fatal(err)
	}
	a1, _ := backup.ParseID(active)
	a2, _ := backup.ParseID(revoked)
	gone := backup.ID{0x77, 0x01}
	data, snaps := storageRepo(t, e.now, a1, a2, gone, backup.ID{0x66})
	e.srv.Data = data

	body := e.do("GET", "/speicher", nil).Body.String()
	if strings.Count(body, `>Sicherungen löschen</a>`) != 2 || !strings.Contains(body, "PC gelöscht") ||
		strings.Contains(body, "/speicher/pc/"+active+"/loeschen") {
		t.Fatalf("Tabelle je PC:\n%s", body)
	}
	if w := e.do("GET", "/speicher/pc/"+active+"/loeschen", nil); w.Code != http.StatusConflict {
		t.Fatalf("aktiver PC: %d", w.Code)
	}
	if body := e.do("GET", "/speicher/pc/"+revoked+"/loeschen", nil).Body.String(); !strings.Contains(body, "Sicherungen von LAGER-03 löschen") ||
		!strings.Contains(body, "1 Stände") {
		t.Fatalf("Bestätigung:\n%s", body)
	}
	if body := e.do("GET", "/pcs/"+revoked, nil).Body.String(); !strings.Contains(body, `href="/speicher/pc/`+revoked+`/loeschen"`) {
		t.Fatal("Verweis im PC-Detail fehlt")
	}
	if w := e.do("POST", "/speicher/pc/"+revoked+"/loeschen", url.Values{"csrf": {csrf}, "bestaetigung": {"BUERO-01"}}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("falscher Name: %d", w.Code)
	}
	w := e.do("POST", "/speicher/pc/"+revoked+"/loeschen", url.Values{"csrf": {csrf}, "bestaetigung": {"lager-03"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) {
		t.Fatalf("Passwort nicht gefragt: %d", w.Code)
	}
	w = e.do("POST", "/speicher/pc/"+revoked+"/loeschen", url.Values{"csrf": {csrf}, "bestaetigung": {"lager-03"}, "reauth_passwort": {"ein sehr langes Passwort"}})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=pc-geloescht-1") {
		t.Fatalf("löschen: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Gelöschter PC: mit der ID, ohne erneute Frage nach dem Passwort.
	w = e.do("POST", "/speicher/pc/"+gone.String()+"/loeschen", url.Values{"csrf": {csrf}, "bestaetigung": {gone.String()}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("gelöschter PC: %d %s", w.Code, w.Body.String())
	}
	h, err := backuprepo.LoadHealth(data)
	if err != nil {
		t.Fatal(err)
	}
	inGrace := map[backup.ID]bool{}
	for _, d := range h.Deleted {
		inGrace[d.ID] = true
	}
	if !inGrace[snaps[1]] || !inGrace[snaps[2]] || inGrace[snaps[0]] {
		t.Fatalf("Karenz: %+v", h.Deleted)
	}
	body = e.do("GET", "/speicher?ok=pc-geloescht-1", nil).Body.String()
	if !strings.Contains(body, "1 Stände in der Karenz") || strings.Count(body, `>Sicherungen löschen</a>`) != 0 {
		t.Fatalf("danach:\n%s", body)
	}
	entries, err := e.st.AuditFor(ctx, []string{"backup-repo.delete-pc"}, 5)
	if err != nil || len(entries) != 2 || entries[1].Target != revoked || entries[1].Actor != "d.admin" {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
}

// TestRemovePath: Pfad aus allen Ständen eines PCs entfernen (I20).
func TestRemovePath(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	b := e.enroll("BUERO-02", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	pb, _ := backup.ParseID(b)
	// Der dritte Stand (wieder von a) liegt in der Karenz.
	data, snaps := storageRepo(t, e.now, pa, pb, pa)
	e.srv.Data = data

	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); !strings.Contains(body, `href="/pcs/`+a+`/sicherung/pfad-entfernen"`) {
		t.Fatal("Verweis im PC-Detail fehlt")
	}
	if body := e.do("GET", "/pcs/"+a+"/sicherung/pfad-entfernen", nil).Body.String(); !strings.Contains(body, "Pfad aus allen Ständen von BUERO-01 entfernen") ||
		!strings.Contains(body, "(1 laut Befunden)") {
		t.Fatalf("Formular:\n%s", body)
	}
	for _, bad := range []string{`C:\*.tmp`, `C:\`, `\\server\x`, `\d1`, `C:/d1`} {
		if w := e.do("POST", "/pcs/"+a+"/sicherung/pfad-entfernen", url.Values{"csrf": {csrf}, "pfad": {bad}}); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	f := url.Values{"csrf": {csrf}, "pfad": {`c:\D1\`}}
	w := e.do("POST", "/pcs/"+a+"/sicherung/pfad-entfernen", f)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `Pfad C:\D1 aus allen Ständen von BUERO-01 entfernen`) {
		t.Fatalf("Rückfrage: %d %s", w.Code, w.Body.String())
	}
	f.Set("reauth_passwort", "ein sehr langes Passwort")
	if w := e.do("POST", "/pcs/"+a+"/sicherung/pfad-entfernen", f); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=pfad-entfernt-1") {
		t.Fatalf("entfernen: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if body := e.do("GET", "/pcs/"+a+"?ok=pfad-entfernt-1", nil).Body.String(); !strings.Contains(body, "Pfad aus 1 Ständen entfernt") {
		t.Error("Meldung fehlt")
	}
	be, err := policy.BackupForAgent(ctx, e.st, a)
	if err != nil || len(be.Policy.Rules) != 1 || be.Policy.Rules[0] != `C:\D1` {
		t.Fatalf("Ausschluss: %+v %v", be.Policy.Rules, err)
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, b); len(be.Policy.Rules) != 0 {
		t.Fatalf("Ausschluss beim anderen PC: %+v", be.Policy.Rules)
	}
	entries, err := e.st.AuditFor(ctx, []string{"backup.remove-path"}, 10)
	if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Detail, `C:\D1 aus 1 von 1 Ständen entfernt, 1 Dateien`) {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
	s, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	sa, _ := s.Index.Snapshots(ctx, pa)
	sb, _ := s.Index.Snapshots(ctx, pb)
	s.Index.Close()
	if len(sa) != 1 || sa[0].Files != 1 || len(sb) != 1 || sb[0].Files != 2 {
		t.Fatalf("Stände danach: %+v %+v", sa, sb)
	}
	// Zurückgeholt aus der Karenz: Der Pfad wird darin erneut entfernt.
	if w := e.do("POST", "/speicher/zurueckholen", url.Values{"csrf": {csrf}, "id": {snaps[2].String()}}); w.Code != http.StatusSeeOther {
		t.Fatalf("zurückholen: %d %s", w.Code, w.Body.String())
	}
	if s, _, _, err = backuprepo.Open(ctx, data); err != nil {
		t.Fatal(err)
	}
	sa, _ = s.Index.Snapshots(ctx, pa)
	s.Index.Close()
	if len(sa) != 2 || sa[0].Files != 1 || sa[1].Files != 1 {
		t.Fatalf("nach dem Zurückholen: %+v", sa)
	}
	if entries, _ := e.st.AuditFor(ctx, []string{"backup-repo.undelete"}, 5); len(entries) != 1 || !strings.Contains(entries[0].Detail, "1 entfernte Pfade darin erneut entfernt") {
		t.Fatalf("Audit-Log Zurückholen: %+v", entries)
	}

	// Noch einmal: kommt nicht mehr vor, nichts geändert.
	if w := e.do("POST", "/pcs/"+a+"/sicherung/pfad-entfernen", f); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "kommt in keinem der 2 Stände vor") {
		t.Fatalf("zweites Mal: %d", w.Code)
	}
	// Belegte Sperre: Hinweis statt Wartezeit.
	unlock, err := backuprepo.Lock(data)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if w := e.do("POST", "/pcs/"+a+"/sicherung/pfad-entfernen", url.Values{"csrf": {csrf}, "pfad": {`C:\d0`}}); w.Code != http.StatusConflict {
		t.Fatalf("Sperre belegt: %d", w.Code)
	}
}

// TestSnapshotBrowse: Stand durchsuchen, Datei und Ordner herunterladen (B5).
func TestSnapshotBrowse(t *testing.T) {
	t.Run("Manifest", func(t *testing.T) { testSnapshotBrowse(t, false) })
	t.Run("Index", func(t *testing.T) { testSnapshotBrowse(t, true) })
}

func testSnapshotBrowse(t *testing.T, index bool) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	b := e.enroll("BUERO-02", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	pb, _ := backup.ParseID(b)
	data, snaps := storageRepo(t, e.now, pa, pb, backup.ID{0x66})
	e.srv.Data = data
	if index {
		indexFiles(t, e)
	}
	base := "/pcs/" + a + "/stand/" + snaps[0].String()

	body := e.do("GET", base, nil).Body.String()
	if !strings.Contains(body, `href="`+base+`?pfad=C%3A" data-nav class="strong">C:</a>`) || strings.Contains(body, "noch nicht im Index") == index {
		t.Fatalf("Volumes:\n%s", body)
	}
	body = e.do("GET", base+"?pfad=C%3A", nil).Body.String()
	if !strings.Contains(body, ">d0") || !strings.Contains(body, "200,0 KB") || !strings.Contains(body, "pfad-entfernen?pfad=C%3a%5cd1") ||
		!strings.Contains(body, `href="`+base+`?pfad=C%3A" data-nav aria-current="true">C:</a>`) {
		t.Fatalf("Ordner:\n%s", body)
	}
	for _, u := range []string{base + "?pfad=C%3A%5Ca%2Fb", "/pcs/" + a + "/stand/" + snaps[1].String(), "/pcs/" + a + "/stand/xyz"} {
		if w := e.do("GET", u, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", u, w.Code)
		}
	}

	// Datei: erst die Rückfrage, dann der Inhalt.
	f := url.Values{"csrf": {csrf}, "pfad": {`C:\d1`}}
	w := e.do("POST", base+"/herunterladen", f)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `C:\d1 aus dem Stand vom`) {
		t.Fatalf("Rückfrage: %d %s", w.Code, w.Body.String())
	}
	f.Set("reauth_passwort", "ein sehr langes Passwort")
	w = e.do("POST", base+"/herunterladen", f)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), bytes.Repeat([]byte{'a'}, 50000)) || !strings.Contains(w.Header().Get("Content-Disposition"), `filename="d1"`) {
		t.Fatalf("Datei: %d %q %d Byte", w.Code, w.Header().Get("Content-Disposition"), w.Body.Len())
	}
	// Volume als ZIP, ohne erneute Frage innerhalb von 5 Minuten.
	w = e.do("POST", base+"/herunterladen", url.Values{"csrf": {csrf}, "nur": {"C:"}})
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("ZIP: %d %s", w.Code, w.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, zf := range zr.File {
		got[zf.Name] = zf.UncompressedSize64
		rc, _ := zf.Open()
		n, err := io.Copy(io.Discard, rc)
		rc.Close()
		if err != nil || uint64(n) != zf.UncompressedSize64 {
			t.Fatalf("%s: %d %v", zf.Name, n, err)
		}
	}
	if len(got) != 2 || got["d0"] != 200000 || got["d1"] != 50000 {
		t.Fatalf("ZIP-Inhalt: %v", got)
	}
	if w := e.do("POST", base+"/herunterladen", url.Values{"csrf": {csrf}, "nur": {`C:\weg`}}); w.Code != http.StatusNotFound {
		t.Fatalf("unbekannter Eintrag: %d", w.Code)
	}
	entries, err := e.st.AuditFor(ctx, []string{"backup.download"}, 10)
	if err != nil || len(entries) != 2 || !strings.Contains(entries[1].Detail, `Datei C:\d1 (50,0 KB)`) || !strings.Contains(entries[0].Detail, "Ordner C: als ZIP") {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
	// Verweis im PC-Detail bei einem abgeschlossenen Lauf.
	runID := strings.Repeat("1", 32)
	e.st.StartBackupRun(ctx, store.BackupRun{ID: runID, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)})
	e.st.FinishBackupRun(ctx, runID, snaps[0].String(), strings.Repeat("b", 64), 2, 250000, e.now.Add(-30*time.Minute))
	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); !strings.Contains(body, `href="`+base+`" class="btn small-btn">Durchsuchen</a>`) {
		t.Fatal("Verweis Durchsuchen fehlt")
	}
}

// TestSnapshotList: alle Stände eines PCs aus dem Index.
func TestSnapshotList(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	// Zwei Stände von a, der zweite in der Karenz.
	data, snaps := storageRepo(t, e.now, pa, pa)
	e.srv.Data = data
	runID := strings.Repeat("1", 32)
	e.st.StartBackupRun(ctx, store.BackupRun{ID: runID, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)})
	e.st.FinishBackupRun(ctx, runID, snaps[0].String(), strings.Repeat("b", 64), 2, 250000, e.now.Add(-30*time.Minute))
	body := e.do("GET", "/pcs/"+a+"/staende", nil).Body.String()
	if !strings.Contains(body, `href="/pcs/`+a+`/stand/`+snaps[0].String()+`" class="btn small-btn">Durchsuchen</a>`) ||
		!strings.Contains(body, `name="stand" value="`+snaps[0].String()+`"`) || strings.Contains(body, snaps[1].String()) ||
		!strings.Contains(body, "Dazu 1 Stände in der Karenz") {
		t.Fatalf("Liste:\n%s", body)
	}
	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); !strings.Contains(body, `href="/pcs/`+a+`/staende">alle Stände</a>`) {
		t.Fatal("Verweis im PC-Detail fehlt")
	}
}

func TestAttachment(t *testing.T) {
	if got := attachment(`Prüfung: a=b@c.txt`); got != `attachment; filename="Pr_fung: a=b@c.txt"; filename*=UTF-8''Pr%C3%BCfung%3A%20a%3Db%40c.txt` {
		t.Errorf("%s", got)
	}
}

// Die Vorschau zählt neue Ausschlüsse im letzten Stand jedes PCs (B4).
func TestRulePreview(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	b := e.enroll("BUERO-02", "0.10.0", false)
	c := e.enroll("BUERO-03", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	pb, _ := backup.ParseID(b)
	pc, _ := backup.ParseID(c)
	data, snaps := storageRepo(t, e.now, pa, pb, pc) // der Stand von BUERO-03 ist gelöscht
	e.srv.Data = data
	for i, id := range []string{a, b, c} {
		run := strings.Repeat(string(rune('1'+i)), 32)
		if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: run, AgentID: id, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.FinishBackupRun(ctx, run, snaps[i].String(), strings.Repeat("b", 64), 2, 250000, e.now.Add(-30*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	on := backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1", "regeln", "*.iso")
	if w := e.do("POST", "/einstellungen/global/sicherung", on); w.Code != http.StatusSeeOther {
		t.Fatalf("speichern: %d %s", w.Code, w.Body.String())
	}
	if body := e.do("GET", "/einstellungen/global/sicherung", nil).Body.String(); !strings.Contains(body, `formaction="/einstellungen/global/sicherung/vorschau"`) {
		t.Fatalf("Knopf fehlt:\n%s", body)
	}
	f := url.Values{"csrf": {csrf}, "regeln": {"\\D1\n*.iso\n"}}
	w := e.do("POST", "/einstellungen/global/sicherung/vorschau", f)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "von 2 der 3 PCs dieses Bereichs, bei 1 PCs ist er nicht mehr") ||
		!strings.Contains(body, `<td class="right">2 <span class="muted small">auf 2 PCs</span></td>`) || !strings.Contains(body, "100,0 KB") ||
		strings.Count(body, `C:\d1</td>`) != 2 || !strings.Contains(body, "schon gespeichert") || strings.Contains(body, `C:\d0`) {
		t.Fatalf("Vorschau: %d\n%s", w.Code, body)
	}
	// Gespeichert ist nichts.
	if body := e.do("GET", "/einstellungen/global/sicherung", nil).Body.String(); strings.Contains(body, `\D1`) {
		t.Fatal("Vorschau hat gespeichert")
	}
	if w := e.do("POST", "/einstellungen/pc/"+a+"/sicherung/vorschau", f); !strings.Contains(w.Body.String(), "im letzten Stand des PCs") || strings.Count(w.Body.String(), `C:\d1</td>`) != 1 {
		t.Fatalf("PC:\n%s", w.Body.String())
	}
	for _, bad := range []string{"", "D:\\..\\x"} {
		if w := e.do("POST", "/einstellungen/global/sicherung/vorschau", url.Values{"csrf": {csrf}, "regeln": {bad}}); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
	if w := e.do("POST", "/einstellungen/global/sicherung/vorschau", url.Values{"regeln": {"*.iso"}}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
}

// TestSnapshotRestore: „Zurückschreiben“ legt den Auftrag ohne
// Passwortabfrage an, aber nur mit aktiver Sicherung (S8, E21).
func TestSnapshotRestore(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = fakeAgents{e.st}
	a := e.enroll("BUERO-01", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	data, snaps := storageRepo(t, e.now, pa, backup.ID{0x66})
	e.srv.Data = data
	base := "/pcs/" + a + "/stand/" + snaps[0].String()
	f := url.Values{"csrf": {csrf}, "nur": {`C:\d1`}}

	if body := e.do("GET", base+"?pfad=C%3A", nil).Body.String(); strings.Contains(body, "zurueckschreiben") {
		t.Error("Knopf ohne aktive Sicherung")
	}
	if w := e.do("POST", base+"/zurueckschreiben", f); w.Code != http.StatusConflict {
		t.Errorf("ohne aktive Sicherung: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/global/sicherung", backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1")); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	if body := e.do("GET", base+"?pfad=C%3A", nil).Body.String(); strings.Count(body, base+"/zurueckschreiben") != 3 {
		t.Error("Knopf fehlt")
	}
	w := e.do("POST", base+"/zurueckschreiben", f)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/pcs/"+a+"?ok=zurueckschreiben" {
		t.Fatalf("Zurückschreiben: %d %s", w.Code, w.Body.String())
	}
	jobs, err := e.st.ListJobs(ctx, a, 5)
	if err != nil || len(jobs) != 1 || jobs[0].Command.Name != protocol.CmdBackupRestore ||
		string(jobs[0].Command.Params) != `{"snapshot":"`+snaps[0].String()+`","entry":3,"mode":"ordner"}` {
		t.Fatalf("Auftrag: %+v %v", jobs, err)
	}
	entries, err := e.st.AuditFor(ctx, []string{"backup.restore"}, 10)
	if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Detail, `C:\d1 aus Stand`) {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
	if w := e.do("POST", base+"/zurueckschreiben", url.Values{"csrf": {csrf}, "nur": {`C:\weg`}}); w.Code != http.StatusNotFound {
		t.Errorf("unbekannter Eintrag: %d", w.Code)
	}
	if w := e.do("POST", base+"/zurueckschreiben", url.Values{"nur": {`C:\d1`}}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
}

// TestOldPC: neu aufgesetzten PC seinem alten zuordnen (B5, S17), dann
// dessen Stände durchsuchen und mit Vermerk zurückschreiben.
func TestOldPC(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = fakeAgents{e.st}
	const pw = "ein sehr langes Passwort"
	oldID := e.enroll("BUERO-01", "0.10.0", false)
	neu := e.enroll("BUERO-01", "0.10.0", false)
	aktiv := e.enroll("LAGER-02", "0.10.0", false)
	po, _ := backup.ParseID(oldID)
	pl, _ := backup.ParseID(aktiv)
	data, snaps := storageRepo(t, e.now, po, pl, backup.ID{0x66})
	e.srv.Data = data
	if w := e.do("POST", "/einstellungen/global/sicherung", backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1")); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	self := "/pcs/" + neu + "/alter-pc"
	stand := "/pcs/" + neu + "/stand/" + snaps[0].String()
	get := func(path string) string {
		t.Helper()
		w := e.do("GET", path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	audit := func(action string) []string {
		t.Helper()
		list, err := e.st.AuditFor(ctx, []string{action}, 10)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range list {
			out = append(out, x.Detail)
		}
		return out
	}

	if body := get("/pcs/" + neu); !strings.Contains(body, self) {
		t.Error("Verweis auf der PC-Seite fehlt")
	}
	// Aktive PCs stehen nicht zur Wahl.
	if body := get(self); strings.Contains(body, `value="`+oldID+`"`) || !strings.Contains(body, "Noch aktive PCs") {
		t.Errorf("aktiver alter PC zur Wahl:\n%s", body)
	}
	pick := url.Values{"csrf": {csrf}, "alt": {oldID}, "reauth_passwort": {pw}}
	if w := e.do("POST", self, pick); w.Code != http.StatusConflict {
		t.Errorf("aktiver alter PC: %d", w.Code)
	}
	if err := e.st.RevokeAgent(ctx, store.Actor{User: "test"}, oldID, "neu aufgesetzt", e.now); err != nil {
		t.Fatal(err)
	}
	if body := get(self); !strings.Contains(body, `value="`+oldID+`" required checked`) || strings.Contains(body, `value="`+aktiv+`"`) {
		t.Errorf("Auswahl:\n%s", body)
	}
	if w := e.do("GET", stand, nil); w.Code != http.StatusNotFound {
		t.Errorf("fremder Stand ohne Zuordnung: %d", w.Code)
	}
	// Die Bestätigung gilt 5 Minuten; danach fragt es wieder.
	e.now = e.now.Add(6 * time.Minute)
	delete(pick, "reauth_passwort")
	if w := e.do("POST", self, pick); !strings.Contains(w.Body.String(), `name="reauth_passwort"`) || len(audit("backup.restore-source")) != 0 {
		t.Errorf("ohne Passwort zugeordnet: %d", w.Code)
	}
	if w := e.do("POST", self, url.Values{"csrf": {csrf}, "alt": {strings.Repeat("0", 31) + "9"}, "reauth_passwort": {pw}}); w.Code != http.StatusNotFound {
		t.Errorf("PC ohne Stände: %d", w.Code)
	}
	pick.Set("reauth_passwort", pw)
	if w := e.do("POST", self, pick); w.Code != http.StatusSeeOther {
		t.Fatalf("zuordnen: %d %s", w.Code, w.Body.String())
	}
	if a := audit("backup.restore-source"); len(a) != 1 || !strings.Contains(a[0], oldID) {
		t.Errorf("Audit-Log: %q", a)
	}

	// Ohne Vermerk: durchsuchen ja, zurückschreiben nein.
	if body := get(self); !strings.Contains(body, stand) || !strings.Contains(body, "restore-allow") {
		t.Errorf("Stände des alten PCs:\n%s", body)
	}
	if body := get(stand + "?pfad=C%3A"); strings.Contains(body, "/zurueckschreiben") || strings.Contains(body, "pfad-entfernen") || !strings.Contains(body, "/herunterladen") {
		t.Errorf("Knöpfe ohne Vermerk:\n%s", body)
	}
	folder := url.Values{"csrf": {csrf}, "nur": {`C:\d1`}}
	original := url.Values{"csrf": {csrf}, "nur": {`C:\d1`}, "ziel": {"original"}}
	for _, f := range []url.Values{folder, original} {
		if w := e.do("POST", stand+"/zurueckschreiben", f); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Vermerk") {
			t.Errorf("%v ohne Vermerk: %d", f, w.Code)
		}
	}

	if err := e.st.SetRestoreAllow(ctx, store.Actor{User: "agent"}, neu, e.now.Add(time.Hour), "gesetzt", e.now); err != nil {
		t.Fatal(err)
	}
	if body := get(stand + "?pfad=C%3A"); strings.Count(body, stand+"/zurueckschreiben") != 4 || !strings.Contains(body, `value="original"`) {
		t.Errorf("Knöpfe mit Vermerk:\n%s", body)
	}
	e.now = e.now.Add(6 * time.Minute)
	if w := e.do("POST", stand+"/zurueckschreiben", original); !strings.Contains(w.Body.String(), `name="reauth_passwort"`) {
		t.Errorf("original ohne Passwort: %d", w.Code)
	}
	if jobs, _ := e.st.ListJobs(ctx, neu, 5); len(jobs) != 0 {
		t.Fatalf("Aufträge ohne Passwort: %+v", jobs)
	}
	original.Set("reauth_passwort", pw)
	if w := e.do("POST", stand+"/zurueckschreiben", original); w.Code != http.StatusSeeOther {
		t.Fatalf("original: %d %s", w.Code, w.Body.String())
	}
	jobs, err := e.st.ListJobs(ctx, neu, 5)
	if err != nil || len(jobs) != 1 || !strings.Contains(string(jobs[0].Command.Params), `"mode":"original"`) {
		t.Fatalf("Auftrag: %+v %v", jobs, err)
	}
	if a := audit("backup.restore"); len(a) != 1 || !strings.Contains(a[0], "an den alten Ort, Stand von BUERO-01 (alter PC von BUERO-01)") {
		t.Errorf("Audit-Log: %q", a)
	}

	// Der Stand eines dritten PCs bleibt zu.
	if w := e.do("GET", "/pcs/"+neu+"/stand/"+snaps[1].String(), nil); w.Code != http.StatusNotFound {
		t.Errorf("Stand eines dritten PCs: %d", w.Code)
	}
	if w := e.do("POST", self+"/aufheben", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Fatalf("aufheben: %d", w.Code)
	}
	if w := e.do("GET", stand, nil); w.Code != http.StatusNotFound {
		t.Errorf("nach dem Aufheben: %d", w.Code)
	}
}
