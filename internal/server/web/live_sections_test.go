package web

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seiten mit Daten von PCs oder vom Dienst aktualisieren ihre Abschnitte
// selbst (static/refresh.js). Jeder Abschnitt ist auch leer da, sonst
// erschiene er erst nach F5, und jede id kommt nur einmal vor.
func TestLiveSectionsOnPages(t *testing.T) {
	e := newEnv(t)
	e.srv.Live = live.New()
	e.srv.Data = t.TempDir()
	e.loggedIn()
	id := e.enroll("BUERO-01", "0.9.0", false)

	pages := map[string][]string{
		"/":                               {"pcs-knoepfe", "kacheln", "aufmerksamkeit", "sicherungen", "aktionen", "pcs-liste", "pcrow-" + id},
		"/offene-updates":                 {"windows", "programme"},
		"/pcs":                            {"pcs-liste", "pcrow-" + id},
		"/pcs/" + id:                      {"pc-kopf", "pc-hinweise", "pc-zustand", "windows-update", "defender", "sicherung", "pc-regeln", "pc-inventar", "pc-laeufe", "pc-auftraege"},
		"/software":                       {"sw-kopf", "sw-fehlen", "sw-pakete"},
		"/software/paket/Mozilla.Firefox": {"paket-fehlen", "paket-pcs", "paket-auftraege"},
		"/ausnahmen":                      {"regeln"},
		"/audit":                          {"audit-kopf", "audit"},
		"/update":                         {"upd-kopf", "upd-schritt", "upd-stand", "releases", "verteilen", "verteilungen", "updates", "laufzeitpakete"},
		"/gruppen":                        {"gruppen"},
		"/sicherung":                      {"sicherung-stand"},
		"/speicher":                       {"speicher-stand"},
		"/speicher/analyse":               {"analyse"},
		"/tokens":                         {"token-setup", "token-liste"},
		"/einstellungen":                  {"bereiche"},
		"/einstellungen/sicherung":        {"bereiche"},
	}
	live := regexp.MustCompile(`<[a-z]+ [^>]*data-live[^>]*>`)
	ids := regexp.MustCompile(`\bid="([^"]+)"`)
	for path, want := range pages {
		w := e.do("GET", path, nil)
		if w.Code != 200 {
			t.Errorf("%s: %d", path, w.Code)
			continue
		}
		body := w.Body.String()
		seen := map[string]bool{}
		for _, tag := range live.FindAllString(body, -1) {
			m := ids.FindStringSubmatch(tag)
			if m == nil {
				t.Errorf("%s: Abschnitt ohne id: %s", path, tag)
				continue
			}
			seen[m[1]] = true
		}
		for _, sec := range want {
			if !seen[sec] {
				t.Errorf("%s: Abschnitt %q fehlt oder aktualisiert sich nicht", path, sec)
			}
		}
		for _, m := range ids.FindAllStringSubmatch(body, -1) {
			if strings.Count(body, `id="`+m[1]+`"`) > 1 {
				t.Errorf("%s: id %q mehrfach", path, m[1])
			}
		}
		if !strings.Contains(body, `<script src="/static/refresh.js" defer></script>`) {
			t.Errorf("%s: ohne refresh.js", path)
		}
	}
	// Die Live-Ansicht des PCs schreibt live.js; refresh.js darf sie nie
	// ersetzen, sonst verlöre live.js seine Elemente.
	if body := e.do("GET", "/pcs/"+id, nil).Body.String(); regexp.MustCompile(`id="live"[^>]*data-live`).MatchString(body) {
		t.Error("Live-Ansicht des PCs als Abschnitt markiert")
	}
}

// Eine Änderung im Webinterface weckt die offenen Seiten sofort, nicht erst
// mit dem Takt von einer Minute; Seitenaufrufe (GET) nicht.
func TestPostWakesOpenPages(t *testing.T) {
	e := newEnv(t)
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	ch, unsub := e.srv.Live.SubscribeAll()
	defer unsub()
	woken := func() bool {
		select {
		case <-ch:
			return true
		case <-time.After(50 * time.Millisecond):
			return false
		}
	}
	e.do("GET", "/gruppen", nil)
	if woken() {
		t.Error("GET weckt die Seiten")
	}
	if w := e.do("POST", "/gruppen", url.Values{"csrf": {csrf}, "name": {"Buchhaltung"}}); w.Code != 303 {
		t.Fatalf("Gruppe anlegen: %d", w.Code)
	}
	if !woken() {
		t.Error("neue Gruppe weckt die offenen Seiten nicht")
	}
}

// Antwortet eine Seite auf ein Formular, kennt ihre Adresse nur POST;
// refresh.js lädt dann die Adresse aus data-refresh nach.
func TestRefreshAfterForm(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	w := e.do("POST", "/tokens", url.Values{"csrf": {csrf}, "laufzeit": {"1h"}})
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `data-refresh="/tokens"`) || !strings.Contains(body, "Neues Token, nur jetzt sichtbar") {
		t.Fatalf("Token erstellen: %d\n%s", w.Code, body)
	}
	// Das Token selbst steht in keinem Abschnitt, sonst verschwände es.
	if fresh := strings.Index(body, `aria-labelledby="fresh"`); fresh < 0 || strings.Contains(body[:fresh], "data-live") {
		t.Error("neues Token in einem Abschnitt, der sich aktualisiert")
	}
}

// Die Seite Speicher lädt von selbst nach, fragt die Sicherungsplatte dabei
// aber nur alle problemTTL oder nach einem neuen Stand der Zahlen.
func TestStorageRefreshSparesDisk(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	data, _ := storageRepo(t, e.now, backup.ID{0x01})
	e.srv.Data = data
	asked := 0
	orig := diskSpace
	diskSpace = func(p string) (uint64, uint64, error) { asked++; return orig(p) }
	defer func() { diskSpace = orig }()
	load := func(hdr ...string) {
		t.Helper()
		if w := e.do("GET", "/speicher", nil, hdr...); w.Code != 200 || !strings.Contains(w.Body.String(), "Ort und Belegung") || strings.Contains(w.Body.String(), "nicht erreichbar") {
			t.Fatalf("Speicher: %d\n%s", w.Code, w.Body.String())
		}
	}
	load()
	load(RefreshHeader, "1")
	load(RefreshHeader, "1")
	if asked != 1 {
		t.Errorf("beim Nachladen %d-mal gefragt, erwartet 1", asked)
	}
	load()
	if asked != 2 {
		t.Errorf("Aufruf durch den Nutzer: %d, erwartet 2", asked)
	}
	s, _, _, err := backuprepo.Open(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	err = backuprepo.UpdateHealth(context.Background(), data, s, e.now.Add(time.Second))
	s.Index.Close()
	if err != nil {
		t.Fatal(err)
	}
	load(RefreshHeader, "1")
	load(RefreshHeader, "1")
	if asked != 3 {
		t.Errorf("nach neuen Zahlen: %d, erwartet 3", asked)
	}
	e.now = e.now.Add(problemTTL)
	load(RefreshHeader, "1")
	if asked != 4 {
		t.Errorf("nach problemTTL: %d, erwartet 4", asked)
	}
}

// „Alter PC“ zeigt den Vermerk von selbst, ohne beim Nachladen das
// Repository zu öffnen; hier hält es die Wartung.
func TestOldPCRefreshWithoutRepo(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	id := e.enroll("BUERO-01", "0.10.0", false)
	old := backup.ID{0x01}
	e.srv.Data, _ = storageRepo(t, e.now, old)
	ctx := context.Background()
	if err := e.st.SetRestoreSource(ctx, store.Actor{User: "test"}, id, old.String(), "ALT-01", e.now); err != nil {
		t.Fatal(err)
	}
	unlock, err := backuprepo.Lock(e.srv.Data)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := e.st.SetRestoreAllow(ctx, store.Actor{User: "agent"}, id, e.now.Add(time.Hour), "gesetzt", e.now); err != nil {
		t.Fatal(err)
	}
	w := e.do("GET", "/pcs/"+id+"/alter-pc", nil, RefreshHeader, "1")
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, "gilt bis") || strings.Count(body, "data-live") != 1 || !strings.Contains(body, `id="alter-pc"`) {
		t.Fatalf("Nachladen: %d\n%s", w.Code, body)
	}
}
