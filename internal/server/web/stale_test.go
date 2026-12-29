package web

import (
	"net/http"
	"net/url"
	"testing"
)

// Ein Formular aus einer früheren Anmeldung sagt, dass nichts geschah, und
// führt zu seiner Seite zurück.
func TestStaleForm(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	pc := e.enroll("BUERO-07", "0.10.4", false)
	for post, back := range map[string]string{
		"/einstellungen/global":           "/einstellungen/global",
		"/pcs/" + pc + "/defender":        "/pcs/" + pc,
		"/pcs/ausfuehren/start":           "/pcs",
		"/update/installieren":            "/update",
		"/einstellungen/update":           "/update",
		"/einstellungen/webinterface":     "/einstellungen/webinterface",
		"/einstellungen/global/sicherung": "/einstellungen/global/sicherung",
	} {
		w := e.do("POST", post, url.Values{"csrf": {"alt"}})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", post, w.Code)
		}
		wantAll(t, post, w.Body.String(), "Es wurde nichts geändert", `<a href="`+back+`">Seite öffnen</a>`)
	}
}
