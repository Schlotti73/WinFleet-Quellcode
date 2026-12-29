package web

import (
	"io/fs"
	"net/http"
	"strings"
	"testing"
)

// Jede Seite nach der Anmeldung hat Hilfe, und jeder Eintrag hat Inhalt.
func TestHelpForEveryPage(t *testing.T) {
	e := newEnv(t)
	for name := range e.srv.pages {
		if helpNone[name] {
			continue
		}
		h := helpFor(name, "")
		if h == nil {
			t.Errorf("keine Hilfe für %s", name)
			continue
		}
		if h.Title == "" || len(h.Sections) == 0 {
			t.Errorf("Hilfe für %s ohne Titel oder Abschnitte", name)
		}
	}
	if h := helpFor("overview.html", "pcs"); h == nil || h.Title != "PCs" {
		t.Errorf("Hilfe der Seite PCs: %+v", h)
	}
}

// Farbschema und Hilfe kommen aus Cookies; unbekannte Werte zählen nicht.
func TestThemeAndHelpCookies(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	get := func(cookies string) string {
		return e.do("GET", "/ausnahmen", nil, "Cookie", CookieName+"="+e.jar+cookies).Body.String()
	}
	body := get("")
	if strings.Contains(body, "data-theme=") && !strings.Contains(body, `data-current=""`) {
		t.Error("ohne Cookie kein festes Farbschema erwartet")
	}
	if !strings.Contains(body, `<html lang="de">`) || !strings.Contains(body, `id="help-panel" aria-labelledby="help-title" hidden`) ||
		!strings.Contains(body, "Hilfe: Ausnahmen") || !strings.Contains(body, `/static/ui.js`) || !strings.Contains(body, `aria-expanded="false"`) {
		t.Errorf("Seite ohne Cookies:\n%s", body)
	}
	if !strings.Contains(body, `class="iconbtn helpbtn" id="help-toggle"`) || strings.Contains(body, `aria-label="Hilfe zu dieser Seite" hidden`) ||
		!strings.Contains(body, `id="tpl-copy"`) {
		t.Error("?-Knopf sichtbar und Vorlage zum Kopieren erwartet")
	}
	body = get("; wf_theme=dark; wf_help=1")
	if !strings.Contains(body, `<html lang="de" data-theme="dark">`) || !strings.Contains(body, `data-current="dark"`) ||
		strings.Contains(body, `aria-labelledby="help-title" hidden`) || !strings.Contains(body, `aria-expanded="true"`) ||
		!strings.Contains(body, `aria-label="Hilfe zu dieser Seite" hidden`) {
		t.Errorf("Seite mit Cookies:\n%s", body)
	}
	body = get(`; wf_theme=x"onload; wf_help=yes`)
	if !strings.Contains(body, `<html lang="de">`) || !strings.Contains(body, `aria-labelledby="help-title" hidden`) {
		t.Error("unbekannte Werte übernommen")
	}
	// Vor der Anmeldung: Farbschema ja, Hilfe nein.
	e.jar = ""
	body = e.do("GET", "/login", nil, "Cookie", "wf_theme=light; wf_help=1").Body.String()
	if !strings.Contains(body, `data-theme="light"`) || strings.Contains(body, "help-panel") {
		t.Errorf("Anmeldeseite:\n%s", body)
	}
}

// Die beiden dunklen Blöcke in app.css (Wahl und System) müssen gleich sein.
func TestDarkBlocksEqual(t *testing.T) {
	b, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := strings.ReplaceAll(string(b), "\r\n", "\n")
	block := func(head string) string {
		i := strings.Index(css, head)
		if i < 0 {
			t.Fatalf("%q fehlt", head)
		}
		rest := css[i+len(head):]
		return strings.TrimSpace(rest[:strings.Index(rest, "}")])
	}
	a, d := block(`:root[data-theme="dark"] {`), block(`:root:not([data-theme="light"]) {`)
	if a != d || !strings.Contains(a, "color-scheme: dark") {
		t.Errorf("dunkle Blöcke weichen ab:\n%s\n---\n%s", a, d)
	}
	// Jede Variable des dunklen Satzes gibt es auch hell.
	light := block(":root {")
	for _, decl := range strings.Split(a, ";") {
		name, _, ok := strings.Cut(strings.TrimSpace(decl), ":")
		if ok && strings.HasPrefix(name, "--") && !strings.Contains(light, name+":") {
			t.Errorf("%s fehlt im hellen Satz", name)
		}
	}
}

// Der Befehl zum Hinweis „Serversicherung veraltet“ steht als Befehl zum
// Kopieren da (pre.cmd), nicht als Fehlercode.
func TestIssueCommandCopyable(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	body := e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, `<pre class="mono cmd cmd-small">winfleet-server backup-schedule -dir &lt;ordner&gt;</pre>`) {
		t.Errorf("Befehl nicht als pre.cmd:\n%s", body)
	}
}

// Jede Tabelle mit Häkchen je PC hat im Kopf das Häkchen „alle
// markieren“, das ui.js steuert und ohne JavaScript verborgen bleibt.
func TestSelectAllInPCTables(t *testing.T) {
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, n := range names {
		b, err := fs.ReadFile(templateFS, n)
		if err != nil {
			t.Fatal(err)
		}
		for i, tbl := range strings.Split(string(b), "<table")[1:] {
			tbl, _, _ = strings.Cut(tbl, "</table>")
			if !strings.Contains(tbl, `type="checkbox" name="id"`) {
				continue
			}
			found++
			if strings.Count(tbl, "data-select-all hidden") != 1 {
				t.Errorf("%s, Tabelle %d: kein Häkchen „alle markieren“ im Kopf", n, i+1)
			}
		}
	}
	if found < 3 {
		t.Errorf("nur %d Vorlagen mit Häkchen je PC gefunden", found)
	}
	js, err := fs.ReadFile(staticFS, "static/ui.js")
	if err != nil || !strings.Contains(string(js), "data-select-all") {
		t.Errorf("ui.js kennt data-select-all nicht (%v)", err)
	}
}

// Das Untermenü „Einstellungen“ ist nur im Bereich offen und markiert genau
// eine Seite (E46).
func TestSettingsMenu(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	pc := e.enroll("BUERO-07", "0.10.5", false)
	nav := func(path string) string {
		w := e.do("GET", path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		_, rest, _ := strings.Cut(w.Body.String(), `<nav class="nav"`)
		out, _, _ := strings.Cut(rest, "</nav>")
		if n := strings.Count(out, `aria-current="page"`); n != 1 {
			t.Errorf("%s: %d Seiten markiert", path, n)
		}
		return out
	}
	for path, want := range map[string]string{
		"/einstellungen": "Zeitpläne", "/einstellungen/global": "Zeitpläne", "/einstellungen/pc/" + pc: "Zeitpläne",
		"/einstellungen/sicherung": "Sicherungsvorgaben", "/einstellungen/global/sicherung": "Sicherungsvorgaben",
		"/ausnahmen": "Ausnahmen", "/gruppen": "Gruppen", "/tokens": "Beitritts-Tokens", "/einstellungen/webinterface": "Webinterface",
	} {
		if out := nav(path); !strings.Contains(out, `class="subnav"`) || !strings.Contains(out, `class="on" aria-current="page">`+want+"</a>") {
			t.Errorf("%s: %q nicht markiert\n%s", path, want, out)
		}
	}
	for _, path := range []string{"/", "/pcs", "/sicherung", "/audit"} {
		if out := nav(path); strings.Contains(out, "subnav") || !strings.Contains(out, `<a href="/einstellungen">Einstellungen</a>`) {
			t.Errorf("%s: Untermenü offen\n%s", path, out)
		}
	}
}
