package web

import "net/http"

// Darstellung je Browser: Farbschema und ob das Hilfe-Panel offen ist.
// static/ui.js schreibt beide Cookies, der Server liest sie beim Rendern,
// damit die Seite gleich richtig erscheint (kein helles Aufblitzen, kein
// springendes Panel). Sie tragen nichts Geheimes; unbekannte Werte zählen
// wie fehlende.
const (
	themeCookie = "wf_theme" // "light" oder "dark"; fehlt: wie das System
	helpCookie  = "wf_help"  // "1": Hilfe offen
)

func themeFrom(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

func helpOpenFrom(r *http.Request) bool {
	c, err := r.Cookie(helpCookie)
	return err == nil && c.Value == "1"
}
