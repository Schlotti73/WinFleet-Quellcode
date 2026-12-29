package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestSettingsAndExclusions(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	a := e.enroll("LAGER-03", "0.6.0", true)
	ctx := context.Background()
	gid, _ := e.st.CreateGroup(ctx, store.Actor{User: "cli"}, "Lager", e.now)
	e.st.SetAgentGroup(ctx, store.Actor{User: "cli"}, []string{a}, gid, e.now)
	gidS := itoa(gid)

	if body := e.do("GET", "/einstellungen", nil).Body.String(); !strings.Contains(body, "Global (alle PCs)") || !strings.Contains(body, "Gruppe Lager") {
		t.Fatalf("Übersicht:\n%s", body)
	}
	// Global: Fenster Di und Do 19 bis 23 Uhr, Neustart nie.
	form := url.Values{"csrf": {csrf}, "w0_tag": {"2", "4"}, "w0_beginn": {"19:00"}, "w0_dauer": {"240"}, "erben_parts": {"1"},
		"nachholen": {"15"}, "verschieben": {"1"}, "verschieben_max": {"2"}, "neustart": {"never"}}
	if w := e.do("POST", "/einstellungen/global", form); w.Code != http.StatusSeeOther {
		t.Fatalf("speichern: %d %s", w.Code, w.Body.String())
	}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("w0_beginn", "25:00")
	if w := e.do("POST", "/einstellungen/global", bad); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Wartungsfenster 1") {
		t.Errorf("ungültige Uhrzeit: %d", w.Code)
	}
	// Gruppe: nur die Neustart-Regel überschreiben.
	group := url.Values{"csrf": {csrf}, "erben_windows": {"1"}, "erben_parts": {"1"}, "erben_catch_up_minutes": {"1"},
		"erben_defer_when_user": {"1"}, "neustart": {"always_with_warning"}}
	if w := e.do("POST", "/einstellungen/gruppe/"+gidS, group); w.Code != http.StatusSeeOther {
		t.Fatalf("Gruppe: %d %s", w.Code, w.Body.String())
	}
	eff, err := policy.ForAgent(ctx, e.st, a, e.now)
	if err != nil {
		t.Fatal(err)
	}
	p := eff.Policy
	if len(p.Windows) != 1 || p.Windows[0].Start != "19:00" || p.Reboot != "always_with_warning" || p.MaxDeferrals != 2 || p.CatchUpMinutes != 15 ||
		len(p.Parts) != 3 || eff.Origins[policy.KeyReboot].Label() != "Gruppe Lager" || eff.Origins[policy.KeyWindows].Label() != "global" {
		t.Fatalf("aufgelöst: %+v %+v", p, eff.Origins)
	}
	body := e.do("GET", "/einstellungen/gruppe/"+gidS, nil).Body.String()
	if !strings.Contains(body, `name="erben_windows" value="1" checked`) || !strings.Contains(body, "Di, Do 19:00–23:00") {
		t.Errorf("Formular der Gruppe:\n%s", body)
	}

	// Ziel: Vorschläge aus dem Inventar, Namen maskiert.
	if _, err := e.st.SaveInventory(ctx, a, protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		{ID: "7zip.7zip", Name: "7-Zip <b>fett</b>", Source: "winget", InstalledVersion: "26.05"},
		{ID: "MSIX\\Foo", Name: "Foo", Source: "msix"},
	}}); err != nil {
		t.Fatal(err)
	}
	body = e.do("GET", "/ausnahmen", nil).Body.String()
	if !strings.Contains(body, `list="ziel-pakete"`) || !strings.Contains(body, `<option value="7zip.7zip">7-Zip &lt;b&gt;fett&lt;/b&gt; · 1 PC</option>`) ||
		strings.Contains(body, "Foo") {
		t.Errorf("Vorschläge fürs Ziel fehlen oder falsch:\n%s", body)
	}

	// Ausnahmen: global ausnehmen, für den PC freigeben.
	ex := url.Values{"csrf": {csrf}, "art": {"kb"}, "ziel": {"5070001"}, "wirkung": {"exclude"}, "bereich": {"global"}, "grund": {"Drucker"}, "bis": {"2099-12-31"}}
	if w := e.do("POST", "/ausnahmen", ex); w.Code != http.StatusSeeOther {
		t.Fatalf("Ausnahme: %d %s", w.Code, w.Body.String())
	}
	ex.Set("ziel", "x; calc")
	if w := e.do("POST", "/ausnahmen", ex); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("ungültiges Ziel: %d", w.Code)
	}
	ex = url.Values{"csrf": {csrf}, "art": {"package"}, "ziel": {"Mozilla.Firefox"}, "wirkung": {"exclude"}, "bereich": {"group:" + gidS}}
	e.do("POST", "/ausnahmen", ex)
	ex.Set("wirkung", "allow")
	ex.Set("bereich", "pc:"+a)
	e.do("POST", "/ausnahmen", ex)
	eff, _ = policy.ForAgent(ctx, e.st, a, e.now)
	if len(eff.Policy.Exclusions) != 1 || eff.Policy.Exclusions[0].Target != "KB5070001" || !eff.Policy.Exclusions[0].Until.After(time.Date(2099, 12, 31, 12, 0, 0, 0, time.Local)) {
		t.Errorf("wirksam: %+v", eff.Policy.Exclusions)
	}
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	for _, want := range []string{"Gruppe Lager", "immer, angemeldete Nutzer mit 15 Minuten Vorwarnung", "KB5070001", "überschrieben von PC", "freigegeben", "Neustart …", "meldet keine Version"} {
		if !strings.Contains(body, want) {
			t.Errorf("PC-Seite ohne %q", want)
		}
	}
	rules, _ := e.st.ExclusionRules(ctx)

	// Bearbeiten: Formular trägt den gespeicherten Stand, Änderung landet im Store.
	kb := rules[0]
	if kb.Target != "KB5070001" {
		t.Fatalf("Reihenfolge: %+v", rules)
	}
	editURL := "/ausnahmen/" + itoa(kb.ID) + "/bearbeiten"
	if body := e.do("GET", "/ausnahmen", nil).Body.String(); !strings.Contains(body, `href="`+editURL+`"`) || !strings.Contains(body, `aria-label="Regel KB5070001 bearbeiten"`) {
		t.Error("Liste ohne Bearbeiten-Knopf")
	}
	body = e.do("GET", editURL, nil).Body.String()
	for _, want := range []string{`value="KB5070001"`, `value="Drucker"`, `value="2099-12-31"`, `<option value="global" selected>`} {
		if !strings.Contains(body, want) {
			t.Errorf("Bearbeiten-Formular ohne %q", want)
		}
	}
	ed := url.Values{"csrf": {csrf}, "art": {"kb"}, "ziel": {"kb5070002"}, "wirkung": {"exclude"}, "bereich": {"group:" + gidS}, "grund": {"Treiber"}, "bis": {"2099-12-31"}}
	if w := e.do("POST", editURL, ed); w.Code != http.StatusSeeOther {
		t.Fatalf("bearbeiten: %d %s", w.Code, w.Body.String())
	}
	after, _ := e.st.ExclusionRules(ctx)
	var got store.ExclusionRule
	for _, x := range after {
		if x.ID == kb.ID {
			got = x
		}
	}
	if got.Target != "KB5070002" || got.Scope != store.ScopeGroup || got.Reason != "Treiber" || !got.Until.Equal(kb.Until) || got.CreatedAt != kb.CreatedAt {
		t.Errorf("nach Bearbeiten: %+v", got)
	}
	ed.Set("ziel", "x; calc")
	if w := e.do("POST", editURL, ed); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Ungültige Ausnahme") {
		t.Errorf("ungültiges Ziel beim Bearbeiten: %d", w.Code)
	}
	ed.Set("ziel", "KB5070002")
	ed.Set("bis", "2001-01-01")
	if w := e.do("POST", editURL, ed); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("Datum in der Vergangenheit: %d", w.Code)
	}
	ed.Set("bis", "")
	ed.Set("bereich", "pc:gibtsnicht")
	if w := e.do("POST", editURL, ed); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Diesen Bereich gibt es nicht mehr.") {
		t.Errorf("unbekannter PC beim Bearbeiten: %d", w.Code)
	}
	if w := e.do("GET", "/ausnahmen/999999/bearbeiten", nil); w.Code != http.StatusNotFound {
		t.Errorf("unbekannte Regel: %d", w.Code)
	}
	ed.Set("bereich", "global")
	ed.Del("csrf")
	if w := e.do("POST", editURL, ed); w.Code == http.StatusSeeOther {
		t.Error("Bearbeiten ohne CSRF-Token angenommen")
	}
	rules, _ = e.st.ExclusionRules(ctx)
	if body := e.do("GET", "/ausnahmen/"+itoa(rules[0].ID)+"/loeschen", nil).Body.String(); !strings.Contains(body, "löschen?") {
		t.Error("Bestätigung")
	}
	if w := e.do("POST", "/ausnahmen/"+itoa(rules[0].ID)+"/loeschen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("löschen: %d", w.Code)
	}

	// Neustart per Klick.
	if body := e.do("GET", "/pcs/"+a+"/neustart", nil).Body.String(); !strings.Contains(body, "1 PC neu starten?") {
		t.Errorf("Neustart-Bestätigung:\n%s", body)
	}
	if w := e.do("POST", "/pcs/"+a+"/neustart", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Neustart: %d", w.Code)
	}
	e.do("POST", "/pcs/"+a+"/neustart", url.Values{"csrf": {csrf}})
	jobs, _ := e.st.ListJobs(ctx, a, 10)
	reboots := 0
	for _, j := range jobs {
		if j.Command.Name == protocol.CmdSystemReboot {
			reboots++
		}
	}
	if reboots != 1 {
		t.Errorf("%d Neustart-Aufträge", reboots)
	}
	// Übersicht: Neustart ausstehend mit Verweis.
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, `href="/pcs/`+a+`/neustart">Neustart …</a>`) {
		t.Error("Übersicht ohne Neustart-Verweis")
	}
	audit := e.do("GET", "/audit", nil).Body.String()
	for _, want := range []string{"setting.set", "exclusion.add", "exclusion.delete", "job.create"} {
		if !strings.Contains(audit, want) {
			t.Errorf("Audit ohne %s", want)
		}
	}
}

// Abstand der Defender-Updates: speichern, auf der PC-Seite anzeigen, und für
// Agents vor MinAgentDefenderHours sichtbar zurückhalten.
func TestDefenderInterval(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	oldPC := e.enroll("ALT-01", "0.9.0", false)
	newPC := e.enroll("NEU-01", protocol.MinAgentDefenderHours, false)
	ctx := context.Background()

	body := e.do("GET", "/einstellungen/global", nil).Body.String()
	if !strings.Contains(body, `name="erben_defender_hours" value="1" checked`) || !strings.Contains(body, `<option value="0" selected>Standard`) {
		t.Fatalf("Formular:\n%s", body)
	}
	form := url.Values{"csrf": {csrf}, "erben_windows": {"1"}, "erben_parts": {"1"}, "erben_catch_up_minutes": {"1"},
		"erben_defer_when_user": {"1"}, "erben_reboot": {"1"}, "defender": {"4"}}
	if w := e.do("POST", "/einstellungen/global", form); w.Code != http.StatusSeeOther {
		t.Fatalf("speichern: %d %s", w.Code, w.Body.String())
	}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Set("defender", "48")
	if w := e.do("POST", "/einstellungen/global", bad); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Defender: 0 bis 24") {
		t.Errorf("48 Stunden: %d", w.Code)
	}
	if body := e.do("GET", "/einstellungen/global", nil).Body.String(); !strings.Contains(body, `<option value="4" selected>alle 4 Stunden`) {
		t.Errorf("gespeicherter Wert fehlt im Formular")
	}
	if body := e.do("GET", "/einstellungen", nil).Body.String(); !strings.Contains(body, "alle 4 Stunden aktualisieren") {
		t.Errorf("Übersicht der Einstellungen:\n%s", body)
	}

	if eff, _ := policy.ForAgent(ctx, e.st, newPC, e.now); eff.Policy.DefenderHours != 4 {
		t.Errorf("neuer Agent: %+v", eff.Policy)
	}
	if eff, _ := policy.ForAgent(ctx, e.st, oldPC, e.now); eff.Policy.DefenderHours != 0 {
		t.Errorf("alter Agent bekommt das Feld: %+v", eff.Policy)
	}
	if body := e.do("GET", "/pcs/"+newPC, nil).Body.String(); !strings.Contains(body, "alle 4 Stunden aktualisieren") || strings.Contains(body, "wirkt erst ab") {
		t.Errorf("PC-Seite, neuer Agent")
	}
	if body := e.do("GET", "/pcs/"+oldPC, nil).Body.String(); !strings.Contains(body, "eingestellter Abstand wirkt erst ab Agent "+protocol.MinAgentDefenderHours) {
		t.Errorf("PC-Seite, alter Agent")
	}

	// Ein Formular ohne das Feld lässt den Abstand stehen.
	delete(form, "defender")
	if w := e.do("POST", "/einstellungen/global", form); w.Code != http.StatusSeeOther {
		t.Fatalf("ohne Feld: %d", w.Code)
	}
	if eff, _ := policy.ForAgent(ctx, e.st, newPC, e.now); eff.Policy.DefenderHours != 4 {
		t.Errorf("Abstand ohne Feld verloren: %+v", eff.Policy)
	}
	form.Set("erben_defender_hours", "1")
	e.do("POST", "/einstellungen/global", form)
	if eff, _ := policy.ForAgent(ctx, e.st, newPC, e.now); eff.Policy.DefenderHours != 0 {
		t.Errorf("Standard nicht wiederhergestellt: %+v", eff.Policy)
	}
}

// Symbol im Infobereich (E41): ab Werk aus, Hinweis neben den technischen
// Einzelheiten, Audit-Log, und für ältere Agents sichtbar zurückgehalten.
func TestTraySetting(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	oldPC := e.enroll("ALT-01", "0.10.2", false)
	newPC := e.enroll("NEU-01", protocol.MinAgentTray, false)
	ctx := context.Background()

	body := e.do("GET", "/einstellungen/global", nil).Body.String()
	for _, want := range []string{`name="erben_tray" value="1" checked`, `name="symbol" value="" checked`, "sieht jeder Nutzer des PCs"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Formular ohne %s", want)
		}
	}
	form := url.Values{"csrf": {csrf}, "erben_windows": {"1"}, "erben_parts": {"1"}, "erben_catch_up_minutes": {"1"},
		"erben_defer_when_user": {"1"}, "erben_reboot": {"1"}, "erben_defender_hours": {"1"}, "symbol": {"alles"}}
	if w := e.do("POST", "/einstellungen/global", form); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("unbekannter Wert: %d", w.Code)
	}
	form.Set("symbol", protocol.TrayDetails)
	if w := e.do("POST", "/einstellungen/global", form); w.Code != http.StatusSeeOther {
		t.Fatalf("speichern: %d %s", w.Code, w.Body.String())
	}
	if eff, _ := policy.ForAgent(ctx, e.st, newPC, e.now); eff.Policy.Tray != protocol.TrayDetails {
		t.Errorf("neuer Agent: %+v", eff.Policy)
	}
	if eff, _ := policy.ForAgent(ctx, e.st, oldPC, e.now); eff.Policy.Tray != "" {
		t.Errorf("alter Agent bekommt das Feld: %+v", eff.Policy)
	}
	if body := e.do("GET", "/pcs/"+oldPC, nil).Body.String(); !strings.Contains(body, "eingestelltes Symbol erscheint erst ab Agent "+protocol.MinAgentTray) {
		t.Error("PC-Seite, alter Agent")
	}
	if body := e.do("GET", "/einstellungen", nil).Body.String(); !strings.Contains(body, "mit technischen Einzelheiten") {
		t.Error("Übersicht der Einstellungen")
	}
	if body := e.do("GET", "/audit", nil).Body.String(); !strings.Contains(body, "tray") {
		t.Error("nicht im Audit-Log")
	}
	// Ein Formular ohne das Feld ändert nichts; „aus“ am PC hebt global auf.
	delete(form, "symbol")
	e.do("POST", "/einstellungen/global", form)
	form.Set("symbol", protocol.TrayOff)
	e.do("POST", "/einstellungen/pc/"+newPC, form)
	if eff, _ := policy.ForAgent(ctx, e.st, newPC, e.now); eff.Policy.Tray != "" || eff.Origins[policy.KeyTray].Label() != "PC" {
		t.Errorf("am PC abgeschaltet: %+v", eff.Policy)
	}
}
