package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/about"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// Server-Update: Hinweis in der Übersicht, Einstellungen, Installieren nur
// per POST mit CSRF.
func TestUpdatePage(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	e.srv.Data = t.TempDir()
	e.srv.Version = "0.9.16"
	ctx := context.Background()

	body := e.do("GET", "/update", nil).Body.String()
	if !strings.Contains(body, "Noch nie gesucht") || !strings.Contains(body, update.DefaultSource) {
		t.Fatalf("Seite ohne Stand:\n%s", body)
	}

	ch := release.Channel{Kind: release.KindChannel, Channel: release.ChannelStable, Version: "0.9.17", File: release.PackageFile("0.9.17"),
		Notes: "Neu: Server-Update"}
	if err := update.SaveStatus(e.srv.Data, update.Status{CheckedAt: e.now, Available: &ch,
		Contents: &update.Contents{Version: "0.9.17", Server: true, Agent: "0.9.17", Setup: true}}); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, "WinFleet 0.9.17 ist verfügbar") ||
		!strings.Contains(body, "Server 0.9.17, Agent 0.9.17 mit Setup") {
		t.Fatalf("Übersicht ohne Hinweis:\n%s", body)
	}
	body = e.do("GET", "/update", nil).Body.String()
	if !strings.Contains(body, "Jetzt installieren") || !strings.Contains(body, "Neu: Server-Update") {
		t.Fatalf("Seite ohne Installieren:\n%s", body)
	}
	// Läuft schon die neue Version, ist nichts mehr verfügbar.
	e.srv.Version = "0.9.17"
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "ist verfügbar") {
		t.Error("Hinweis trotz installierter Version")
	}
	e.srv.Version = "0.9.16"

	// Installieren: ohne CSRF verboten, sonst der Hook mit dem Konto.
	var got store.Actor
	e.srv.Update.Install = func(_ context.Context, a store.Actor, out io.Writer) error {
		got = a
		io.WriteString(out, "Paket WinFleet 0.9.17 geprüft")
		return nil
	}
	if w := e.do("POST", "/update/installieren", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
	w := e.do("POST", "/update/installieren", url.Values{"csrf": {csrf}})
	if w.Code != http.StatusOK || got.User == "" || !strings.Contains(w.Body.String(), "Installation gestartet") ||
		!strings.Contains(w.Body.String(), "Paket WinFleet 0.9.17 geprüft") || !strings.Contains(w.Body.String(), `data-refresh="/update"`) {
		t.Fatalf("Installieren: %d %+v\n%s", w.Code, got, w.Body.String())
	}

	// Einstellungen: ungültige Quelle abgelehnt, gültige gespeichert.
	if w := e.do("POST", "/einstellungen/update", url.Values{"csrf": {csrf}, "channel": {"vorschau"}, "source": {"http://x/"}}); w.Code != http.StatusBadRequest {
		t.Errorf("http-Quelle: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/update", url.Values{"csrf": {csrf}, "channel": {"nachts"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unbekannter Kanal: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/update", url.Values{"csrf": {csrf}, "channel": {"vorschau"}, "source": {`\\nas\winfleet`}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Speichern: %d", w.Code)
	}
	cfg, err := e.srv.updateConfig(ctx)
	if err != nil || cfg.Enabled || cfg.Channel != release.ChannelPreview || cfg.Source != `\\nas\winfleet` {
		t.Fatalf("%+v, %v", cfg, err)
	}
	list, _ := e.st.Audit(ctx, 3)
	var details []string
	for _, a := range list {
		if a.Action == "setting.set" {
			details = append(details, a.Detail)
		}
	}
	if all := strings.Join(details, " "); !strings.Contains(all, update.SettingChannel+`="vorschau"`) || !strings.Contains(all, update.SettingEnabled+"=false") {
		t.Errorf("Audit: %+v", list)
	}

	// Suche ohne Hook gibt es nicht; mit Hook leitet sie zurück.
	if w := e.do("POST", "/update/suchen", url.Values{"csrf": {csrf}}); w.Code != http.StatusNotFound {
		t.Errorf("Suche ohne Hook: %d", w.Code)
	}
	done := make(chan struct{})
	e.srv.Update.Check = func(context.Context) error { close(done); return nil }
	if w := e.do("POST", "/update/suchen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("Suche: %d", w.Code)
	}
	<-done
}

func TestAboutPage(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	e.srv.Version = "0.9.16"
	body := e.do("GET", "/ueber", nil).Body.String()
	if !strings.Contains(body, "Über WinFleet") || !strings.Contains(body, "0.9.16") || !strings.Contains(body, "DRITTANBIETER.txt") {
		t.Fatalf("Seite:\n%s", body)
	}
	for _, want := range []string{about.Source, "auf eigene Gefahr", "8. Haftungsausschluss"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q fehlt", want)
		}
	}
	if strings.Contains(strings.ToLower(body), "paypal") {
		t.Error("Spendenlink auf der Seite")
	}
}
