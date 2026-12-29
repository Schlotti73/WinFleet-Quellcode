package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/server/web"
)

func TestCutAndText(t *testing.T) {
	const page = `<main><div id="sicherungen" data-live>
	<section><div class="row"><b>57 % &middot; geprüft</b><svg><title>x</title></svg></div></section></div><div id="aktionen">nein</div></main>`
	s, err := cut(page, "sicherungen")
	if err != nil || text(s) != "57 % · geprüft" {
		t.Errorf("%q %v", text(s), err)
	}
	if _, err := cut(page, "fehlt"); err == nil {
		t.Error("fehlender Abschnitt ohne Fehler")
	}
	if _, err := login("https://winfleet.example/setup?t=x", "probe"); err == nil {
		t.Error("fremder Server angenommen")
	}
}

func TestSubmit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(web.CookieName)
		if err != nil || c.Value != "s" {
			http.Error(w, "ohne Sitzung", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<form><input type="hidden" name="csrf" value="a&#43;b"></form>`)
			return
		}
		if r.FormValue("csrf") != "a+b" || r.FormValue("bestaetigung") != "Mein Programm" || r.URL.Query().Get("eintrag") != `ARP\Machine\X64\{A}` {
			http.Error(w, "falsch", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/fertig", http.StatusSeeOther)
	}))
	defer srv.Close()
	st := state{Base: srv.URL, Cookie: "s"}
	path := "/entfernen?eintrag=" + url.QueryEscape(`ARP\Machine\X64\{A}`)
	if to, err := submit(st, "", path, url.Values{"bestaetigung": {"Mein Programm"}}); err != nil || to != "/fertig" {
		t.Errorf("%q %v", to, err)
	}
	if _, err := submit(st, "/", path, url.Values{}); err == nil {
		t.Error("Ablehnung nicht gemeldet")
	}
}
