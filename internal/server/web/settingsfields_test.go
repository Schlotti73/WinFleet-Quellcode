package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

var (
	inputRe  = regexp.MustCompile(`<input [^>]*>`)
	selectRe = regexp.MustCompile(`(?s)<select name="([^"]+)"[^>]*>(.*?)</select>`)
	optionRe = regexp.MustCompile(`<option value="([^"]*)" selected>`)
	attrRe   = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
	areaRe   = regexp.MustCompile(`(?s)<textarea [^>]*name="([^"]+)"[^>]*>(.*?)</textarea>`)
)

// submit liest das Einstellungsformular einer Seite so, wie der Browser es
// abschicken würde.
func submit(t *testing.T, body string) url.Values {
	t.Helper()
	i := strings.Index(body, `class="settings"`)
	if i < 0 {
		t.Fatalf("kein Formular:\n%s", body)
	}
	body = body[i:]
	body = body[:strings.Index(body, "</form>")]
	out := url.Values{}
	for _, tag := range inputRe.FindAllString(body, -1) {
		a := map[string]string{}
		for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
			a[m[1]] = html.UnescapeString(m[2])
		}
		if (a["type"] == "checkbox" || a["type"] == "radio") && !strings.Contains(tag, " checked") {
			continue
		}
		out.Add(a["name"], a["value"])
	}
	for _, m := range selectRe.FindAllStringSubmatch(body, -1) {
		o := optionRe.FindStringSubmatch(m[2])
		if o == nil {
			t.Fatalf("Auswahl %s ohne gewählten Wert", m[1])
		}
		out.Add(m[1], o[1])
	}
	for _, m := range areaRe.FindAllStringSubmatch(body, -1) {
		out.Add(m[1], html.UnescapeString(m[2]))
	}
	return out
}

// Ein geänderter Wert mit noch angekreuztem „erben“ wird nie still
// verworfen (E43); so ging der Abstand der Defender-Updates verloren.
func TestInheritedChangeIsRefused(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	pc := e.enroll("BUERO-07", protocol.MinAgentTray, false)
	gid, _ := e.st.CreateGroup(ctx, store.Actor{User: "cli"}, "Büro", e.now)
	e.st.SetAgentGroup(ctx, store.Actor{User: "cli"}, []string{pc}, gid, e.now)
	hours := func() int {
		eff, err := policy.ForAgent(ctx, e.st, pc, e.now)
		if err != nil {
			t.Fatal(err)
		}
		return eff.Policy.DefenderHours
	}
	get := func(path string) url.Values {
		f := submit(t, e.do("GET", path, nil).Body.String())
		f.Set("csrf", csrf)
		return f
	}

	const global = "/einstellungen/global"
	f := get(global)
	// Unverändert abgeschickt: alles bleibt Standard, auf beiden Seiten.
	for _, p := range []string{global, global + "/sicherung", "/einstellungen/pc/" + pc, "/einstellungen/pc/" + pc + "/sicherung"} {
		if w := e.do("POST", p, get(p)); w.Code != http.StatusSeeOther {
			t.Fatalf("%s unverändert: %d\n%s", p, w.Code, w.Body.String())
		}
	}
	if s, _ := e.st.Settings(ctx); len(s) != 0 {
		t.Fatalf("unverändertes Formular hat gespeichert: %+v", s)
	}

	f.Set("defender", "3")
	f.Set("nachholen", "33")
	w := e.do("POST", global, f)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Wert mit angekreuztem Standard: %d", w.Code)
	}
	body := w.Body.String()
	wantAll(t, "Meldung", body, "Nachholen, Defender-Definitionen: Wert geändert, aber „Standard“ ist noch angekreuzt. Es wurde nichts gespeichert.",
		`<option value="3" selected>`, `name="nachholen" min="0" max="240" value="33"`)
	if s, _ := e.st.Settings(ctx); len(s) != 0 {
		t.Fatalf("trotz Meldung gespeichert: %+v", s)
	}
	// Noch einmal abgeschickt wird es wieder abgewiesen; ohne die Häkchen gilt es.
	f = submit(t, body)
	f.Set("csrf", csrf)
	if w := e.do("POST", global, f); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("zweites Mal: %d", w.Code)
	}
	f.Del("erben_defender_hours")
	f.Del("erben_catch_up_minutes")
	if w := e.do("POST", global, f); w.Code != http.StatusSeeOther || hours() != 3 {
		t.Fatalf("ohne Häkchen: %d, %d Stunden", w.Code, hours())
	}

	// Gruppe: abweichender Wert; die Seite global nennt ihn mit Link.
	group := "/einstellungen/gruppe/" + itoa(gid)
	f = get(group)
	if f.Get("defender") != "3" || f.Get("erben_defender_hours") != "1" {
		t.Fatalf("Gruppe erbt nicht: %v", f)
	}
	f.Del("erben_defender_hours")
	f.Set("defender", "12")
	e.do("POST", group, f)
	f = get("/einstellungen/pc/" + pc)
	f.Del("erben_defender_hours")
	f.Set("defender", "0")
	e.do("POST", "/einstellungen/pc/"+pc, f)
	body = e.do("GET", global, nil).Body.String()
	wantAll(t, "Abweichungen", body, `Abweichend: <a href="`+group+`">Gruppe Büro</a> (alle 12 Stunden aktualisieren), <a href="/einstellungen/pc/`+pc+`">BUERO-07</a> (aktualisieren, wenn älter`)
	if body := e.do("GET", group, nil).Body.String(); !strings.Contains(body, `Abweichend: <a href="/einstellungen/pc/`+pc) {
		t.Error("Gruppe nennt ihren PC nicht")
	}

	// Eigenen Wert bewusst wieder erben, mit und ohne zurückgesetztes Feld.
	f = get(group)
	f.Set("erben_defender_hours", "1")
	if w := e.do("POST", group, f); w.Code != http.StatusSeeOther {
		t.Fatalf("wieder erben: %d %s", w.Code, w.Body.String())
	}
	f = get("/einstellungen/pc/" + pc)
	f.Set("erben_defender_hours", "1")
	f.Set("defender", "3")
	if w := e.do("POST", "/einstellungen/pc/"+pc, f); w.Code != http.StatusSeeOther || hours() != 3 {
		t.Fatalf("PC wieder erben: %d, %d Stunden", w.Code, hours())
	}
}

// Sicherung: dieselbe Prüfung, Schieberegler und Eingaben nach einem Fehler.
func TestBackupSwitches(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	pc := e.enroll("BUERO-07", "0.10.4", false)
	page := "/einstellungen/pc/" + pc + "/sicherung"
	f := submit(t, e.do("GET", page, nil).Body.String())
	f.Set("csrf", csrf)
	for _, name := range []string{"sicherung", "systemordner", "getaktet", "defender"} {
		if len(f[name]) != 1 || f.Get(name) != "0" {
			t.Fatalf("%s: %v", name, f[name])
		}
	}
	f.Add("sicherung", "1") // Regler an, „erben“ sitzt noch
	f.Set("regeln", "*.iso\nC:/falsch")
	f.Set("bandbreite", "500")
	w := e.do("POST", page, f)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("Regler mit „erben“: %d", w.Code)
	}
	wantAll(t, "Fehlerseite", w.Body.String(), "Sicherung, Upload: Wert geändert, aber „erben“", `name="sicherung" value="1" checked`, `value="500"`, "C:/falsch")

	f.Del("erben_backup_enabled")
	f.Del("erben_backup_bandwidth_kbps")
	f.Set("regeln", "*.iso")
	if w := e.do("POST", page, f); w.Code != http.StatusSeeOther {
		t.Fatalf("speichern: %d %s", w.Code, w.Body.String())
	}
	if be, _ := policy.BackupForAgent(ctx, e.st, pc); !be.Enabled || be.Policy.BandwidthKBps != 500 {
		t.Fatalf("nicht gespeichert: %+v", be)
	}
	// Ein Formular ohne Regler (alte Seite) lässt den Wert stehen.
	f = submit(t, e.do("GET", page, nil).Body.String())
	f.Set("csrf", csrf)
	f.Del("sicherung")
	e.do("POST", page, f)
	if be, _ := policy.BackupForAgent(ctx, e.st, pc); !be.Enabled {
		t.Fatal("fehlendes Feld hat die Sicherung abgeschaltet")
	}
}

// Vom PC in die Einstellungen führt ein Weg zurück.
func TestSettingsWayBack(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	pc := e.enroll("BUERO-07", "0.10.4", false)
	for _, p := range []string{"/einstellungen/pc/" + pc, "/einstellungen/pc/" + pc + "/sicherung"} {
		body := e.do("GET", p+"?ok=gespeichert", nil).Body.String()
		wantAll(t, p, body, `<a href="/pcs">PCs</a> › <a href="/pcs/`+pc+`">BUERO-07</a> › `, `<a href="/pcs/`+pc+`" class="btn small-btn">Zurück zu BUERO-07</a>`,
			`<a href="/pcs/`+pc+`" class="btn">Abbrechen</a>`, `Verbindung. <a href="/pcs/`+pc+`">Zurück zu BUERO-07</a></p>`)
	}
	if body := e.do("GET", "/einstellungen/global?ok=gespeichert", nil).Body.String(); strings.Contains(body, "Zurück zu") {
		t.Error("global führt zu einem PC zurück")
	}
}
