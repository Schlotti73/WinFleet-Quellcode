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
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestMarkerTexts(t *testing.T) {
	for in, want := range map[string]string{
		"a\r\nb":              "a\nb",
		"a\x00\tb":            "a␀␉b",
		"gpj.\u202eexe\u200b": "gpj.[U+202E]exe[U+200B]",
		"Größe – 5 €":         "Größe – 5 €",
	} {
		if got := visibleText(in, true); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := visibleText("a\nb", false); got != "a␊b" {
		t.Errorf("Pfad: %q", got)
	}
	for path, want := range map[string]string{
		`\`: "das ganze Laufwerk", `\users`: "alle Benutzerprofile", `\Users\anna`: "das ganze Benutzerprofil anna",
		`\Users\anna\Spiele`: "", `\Spiele`: "", `\Daten\Users`: "",
	} {
		if got := markerBroad(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// TestBackupMarkerPage: Markierungen bestätigen, ablehnen, zurücknehmen und
// löschen (I13), mit Passwort (I16).
func TestBackupMarkerPage(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.10.0", false)
	other := e.enroll("BUERO-02", "0.10.0", false)
	vol := "11111111-2222-3333-4444-555555555555"
	sha := func(c string) string { return strings.Repeat(c, 64) }
	pend := func(path, c, content string) protocol.BackupMarker {
		return protocol.BackupMarker{Volume: vol, Label: "C:", Path: path, SHA256: sha(c), Content: content, State: protocol.MarkerPending,
			BackupCount: protocol.BackupCount{Files: 7, Bytes: 5e9}}
	}
	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); strings.Contains(body, "Markierungsdateien</h3>") {
		t.Fatal("Abschnitt ohne Markierungen")
	}
	own := []store.ServerBackupMarker{{Marker: protocol.Marker{Volume: vol, Path: `\ProgramData\WinFleet`, SHA256: sha("d")}, Content: "Datenordner"}}
	if _, err := e.st.SetServerBackup(ctx, own, nil, "", e.now); err != nil {
		t.Fatal(err)
	}
	list := []protocol.BackupMarker{pend(`\Spiele`, "a", "neu <b>ladbar</b>\nzweite Zeile"), pend(`\Users\anna`, "b", ""),
		pend(`\X1`, "c", ""), pend(`\X2`, "c", ""), pend(`\X3`, "c", ""),
		{Volume: vol, Label: "C:", Path: `\Kaputt`, State: protocol.MarkerInvalid},
		{Volume: vol, Label: "C:", Path: `\ProgramData\WinFleet`, SHA256: sha("d"), State: protocol.MarkerConfirmed}}
	run := func(n string, list []protocol.BackupMarker) {
		t.Helper()
		e.now = e.now.Add(time.Minute) // jeder Lauf endet später als der vorige
		id := strings.Repeat(n, 32)
		if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: id, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(protocol.BackupReport{Markers: list})
		if err := e.st.SetBackupReport(ctx, id, raw); err != nil {
			t.Fatal(err)
		}
		if err := e.st.NoteBackupMarkers(ctx, a, list, true, e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.FinishBackupRun(ctx, id, strings.Repeat(n, 32), sha("e"), 1, 1, e.now); err != nil {
			t.Fatal(err)
		}
	}
	run("1", list)
	body := e.do("GET", "/pcs/"+a, nil).Body.String()
	for _, want := range []string{`C:\Spiele`, "neu &lt;b&gt;ladbar&lt;/b&gt;\nzweite Zeile", "Bestätigt nähme sie das ganze Benutzerprofil anna", "wartet, wird gesichert",
		`C:\Kaputt`, "Vom Server ausgenommen", `C:\ProgramData\WinFleet`} {
		if !strings.Contains(body, want) {
			t.Errorf("PC-Detail ohne %q", want)
		}
	}
	if strings.Contains(body, `value="\ProgramData\WinFleet"`) {
		t.Error("Markierung des Servers lässt sich ändern")
	}
	body = e.do("GET", "/", nil).Body.String()
	for _, want := range []string{`Markierungsdatei wartet auf Bestätigung: C:\Spiele`, "2 weitere Markierungsdateien warten auf Bestätigung", `/pcs/` + a + `#markierungen`} {
		if !strings.Contains(body, want) {
			t.Errorf("Übersicht ohne %q", want)
		}
	}
	if t.Failed() {
		t.Fatal(body)
	}

	target := "/pcs/" + a + "/sicherung/markierung"
	form := func(path, c, action string) url.Values {
		return url.Values{"csrf": {csrf}, "volume": {vol}, "pfad": {path}, "sha256": {sha(c)}, "aktion": {action}}
	}
	confirmed := func() int {
		m, err := e.st.ConfirmedBackupMarkers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(m[a])
	}
	expect := func(f url.Values, ok string) {
		t.Helper()
		if w := e.do("POST", target, f); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok="+ok+"#") {
			t.Fatalf("%s: %d %s", ok, w.Code, w.Header().Get("Location"))
		}
	}
	// Anderer PC, anderer Inhalt, die des Servers, unbekannte Aktion.
	if w := e.do("POST", "/pcs/"+other+"/sicherung/markierung", form(`\Spiele`, "a", "bestaetigen")); w.Code != http.StatusNotFound {
		t.Fatalf("anderer PC: %d", w.Code)
	}
	if w := e.do("POST", target, form(`\Spiele`, "b", "bestaetigen")); w.Code != http.StatusNotFound {
		t.Fatalf("anderer Inhalt: %d", w.Code)
	}
	if w := e.do("POST", target, form(`\ProgramData\WinFleet`, "d", "ablehnen")); w.Code != http.StatusNotFound {
		t.Fatalf("Markierung des Servers: %d", w.Code)
	}
	if w := e.do("POST", target, form(`\Spiele`, "a", "x")); w.Code != http.StatusBadRequest {
		t.Fatalf("unbekannte Aktion: %d", w.Code)
	}
	if w := e.do("POST", target, form(`\Spiele`, "a", "loeschen")); w.Code != http.StatusConflict {
		t.Fatalf("wartende löschen: %d", w.Code)
	}
	// Bestätigen und Ablehnen nur mit Passwort.
	w := e.do("POST", target, form(`\Users\anna`, "b", "bestaetigen"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) || !strings.Contains(w.Body.String(), "nimmt das ganze Benutzerprofil anna aus der Sicherung") {
		t.Fatalf("Rückfrage: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", target, form(`\Users\anna`, "b", "ablehnen")); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="reauth_passwort"`) {
		t.Fatalf("Rückfrage beim Ablehnen: %d", w.Code)
	}
	if confirmed() != 0 {
		t.Fatal("ohne Passwort bestätigt")
	}
	f := form(`\Spiele`, "a", "bestaetigen")
	f.Set("reauth_passwort", "ein sehr langes Passwort")
	expect(f, "markierung-bestaetigt")
	expect(form(`\Users\anna`, "b", "ablehnen"), "markierung-abgelehnt")
	if confirmed() != 1 {
		t.Fatal("nicht bestätigt")
	}
	body = e.do("GET", "/pcs/"+a+"?ok=markierung-bestaetigt", nil).Body.String()
	for _, want := range []string{"Markierung bestätigt.", "bestätigt, ausgenommen", "abgelehnt, wird gesichert", ">Zurücknehmen<"} {
		if !strings.Contains(body, want) {
			t.Fatalf("PC-Detail ohne %q:\n%s", want, body)
		}
	}
	// Die Datei fehlt beim nächsten Lauf; die wartenden sind weg.
	run("2", []protocol.BackupMarker{{Volume: vol, Path: `\Spiele`, SHA256: sha("a"), State: protocol.MarkerMissing}})
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	if !strings.Contains(body, "Datei fehlt") || !strings.Contains(body, "Eintrag löschen") || strings.Contains(body, `C:\X1`) {
		t.Fatalf("fehlende Datei:\n%s", body)
	}
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "Markierungsdatei") {
		t.Fatal("Übersicht meldet noch eine Markierung")
	}
	// Zurücknehmen und Löschen ohne Passwort.
	e.now = e.now.Add(6 * time.Minute)
	expect(form(`\Spiele`, "a", "ablehnen"), "markierung-zurueck")
	if confirmed() != 0 {
		t.Fatal("noch bestätigt")
	}
	expect(form(`\Spiele`, "a", "loeschen"), "markierung-geloescht")
	if m, _ := e.st.BackupMarkers(ctx, a); len(m) != 1 {
		t.Fatalf("%+v", m)
	}
}
