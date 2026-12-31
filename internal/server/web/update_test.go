package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	putPackage(t, e.srv.Data, ch.File)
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
	// Fehlt das Paket (nach einem Rücksprung), ist es nur bekannt.
	os.Remove(update.PackagePath(e.srv.Data, ch))
	body = e.do("GET", "/update", nil).Body.String()
	if strings.Contains(body, "Jetzt installieren") || strings.Contains(body, "Kein neueres Paket") || !strings.Contains(body, "ist bekannt, das Paket liegt aber nicht mehr hier") {
		t.Fatalf("Seite ohne Paketdatei:\n%s", body)
	}
	putPackage(t, e.srv.Data, ch.File)
	// Läuft schon die neue Version, ist nichts mehr verfügbar.
	e.srv.Version = "0.9.17"
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "ist verfügbar") {
		t.Error("Hinweis trotz installierter Version")
	}
	e.srv.Version = "0.9.16"

	// Installieren: ohne CSRF verboten, sonst der Hook mit dem Konto.
	var got store.Actor
	var installErr error
	starts, proceed := 0, make(chan struct{})
	e.srv.Update.Install = func(ctx context.Context, a store.Actor, out io.Writer) error {
		got = a
		starts++
		io.WriteString(out, "Paket WinFleet 0.9.17 geprüft")
		<-proceed
		return errors.Join(installErr, ctx.Err())
	}
	wait := func() {
		t.Helper()
		for range 500 {
			if running, _ := e.srv.install.state(); !running {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("Installation endet nicht")
	}
	if w := e.do("POST", "/update/installieren", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
	// Die Antwort kommt sofort, die Installation läuft weiter, auch wenn der
	// Browser seine Anfrage beendet; ein zweiter Klick startet keine zweite.
	reqCtx, leave := context.WithCancel(ctx)
	for range 2 {
		w := e.doCtx(reqCtx, "POST", "/update/installieren", url.Values{"csrf": {csrf}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/update?ok=installation" {
			t.Fatalf("Installieren: %d %s", w.Code, w.Header().Get("Location"))
		}
	}
	leave()
	body = e.do("GET", "/update?ok=installation", nil).Body.String()
	if !strings.Contains(body, "Installation gestartet") || !strings.Contains(body, "disabled>Installation läuft …") || strings.Contains(body, "Jetzt installieren") {
		t.Fatalf("Knopf während der Installation nicht gesperrt:\n%s", body)
	}
	proceed <- struct{}{}
	wait()
	body = e.do("GET", "/update", nil).Body.String()
	if starts != 1 || got.User == "" || !strings.Contains(body, "Paket WinFleet 0.9.17 geprüft") || strings.Contains(body, "Installation gescheitert") ||
		!strings.Contains(body, "Jetzt installieren") {
		t.Fatalf("nach der Installation: %d Starts, %+v\n%s", starts, got, body)
	}
	// Ein Fehlschlag bleibt auf der Seite stehen.
	installErr = errors.New("Platte voll")
	e.do("POST", "/update/installieren", url.Values{"csrf": {csrf}})
	proceed <- struct{}{}
	wait()
	for range 2 {
		if body := e.do("GET", "/update", nil).Body.String(); !strings.Contains(body, "Installation gescheitert:</strong> Platte voll") {
			t.Fatalf("Fehler fehlt:\n%s", body)
		}
	}
	// Läuft ein Tausch, etwa aus dem Menü, ist der Knopf ebenso gesperrt.
	for phase, locked := range map[string]bool{update.PhaseRunning: true, update.PhaseFailed: false} {
		if err := update.SaveSwap(e.srv.Data, update.Swap{From: "0.9.16", To: "0.9.17", Phase: phase, Started: e.now}); err != nil {
			t.Fatal(err)
		}
		if body := e.do("GET", "/update", nil).Body.String(); strings.Contains(body, "Installation läuft …") != locked {
			t.Errorf("Tausch %q: gesperrt %v erwartet", phase, locked)
		}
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

func putPackage(t *testing.T, data, name string) {
	t.Helper()
	if err := os.MkdirAll(update.Dir(data), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(update.Dir(data), name), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}
