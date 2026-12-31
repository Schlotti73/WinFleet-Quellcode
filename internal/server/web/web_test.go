package web

import (
	"context"
	"encoding/base32"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

type env struct {
	t   *testing.T
	st  *store.Store
	srv *Server
	h   http.Handler
	now time.Time
	jar string // Sitzungs-Cookie
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := auth.LoadOrCreateKey(filepath.Join(dir, auth.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, box, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, srv: srv, now: time.Date(2026, 11, 26, 14, 0, 5, 0, time.UTC)}
	srv.Now = func() time.Time { return e.now }
	e.h = srv.Handler()
	return e
}

func (e *env) do(method, target string, form url.Values, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.doCtx(context.Background(), method, target, form, hdr...)
}

func (e *env) doCtx(ctx context.Context, method, target string, form url.Values, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "https://winfleet.test"+target, body)
	r = r.WithContext(ctx)
	r.RemoteAddr = "192.168.10.5:50000"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if e.jar != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: e.jar})
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == CookieName {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
				e.t.Errorf("Cookie-Attribute: %+v", c)
			}
			e.jar = c.Value
		}
	}
	return w
}

var hiddenRe = regexp.MustCompile(`name="(\w+)" value="([^"]*)"`)

func hidden(body string) map[string]string {
	out := map[string]string{}
	for _, m := range hiddenRe.FindAllStringSubmatch(body, -1) {
		out[m[1]] = html.UnescapeString(m[2])
	}
	return out
}

var secretRe = regexp.MustCompile(`class="mono secret">([A-Z2-7 ]+)<`)

// setup richtet ein Konto ein und liefert TOTP-Geheimnis und
// Wiederherstellungscodes.
func (e *env) setup(name, pw string) ([]byte, []string) {
	e.t.Helper()
	tok, _, err := e.st.CreateSetupLink(context.Background(), store.Actor{User: "start"}, time.Hour, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	w := e.do("GET", "/setup?t="+tok, nil)
	if w.Code != 200 || w.Header().Get("Referrer-Policy") != "same-origin" {
		e.t.Fatalf("Einrichtung Schritt 1: %d", w.Code)
	}
	w = e.do("POST", "/setup", url.Values{"t": {tok}, "name": {name}, "password": {pw}, "password2": {pw + "x"}})
	if w.Code != 422 || !strings.Contains(w.Body.String(), "stimmen nicht überein") {
		e.t.Errorf("abweichende Passwörter: %d", w.Code)
	}
	// So sendet ein Browser, wenn die Seite unter Referrer-Policy no-referrer
	// geladen wurde (Pilot-Einrichtung 2026-12-18).
	w = e.do("POST", "/setup", url.Values{"t": {tok}, "name": {name}, "password": {pw}, "password2": {pw}},
		"Origin", "null", "Sec-Fetch-Site", "same-origin")
	body := w.Body.String()
	m := secretRe.FindStringSubmatch(body)
	if w.Code != 200 || m == nil || !strings.Contains(body, "data:image/png;base64,") {
		e.t.Fatalf("Schritt 2: %d\n%s", w.Code, body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(m[1], " ", ""))
	if err != nil {
		e.t.Fatal(err)
	}
	h := hidden(body)
	w = e.do("POST", "/setup/confirm", url.Values{"t": {tok}, "pending": {h["pending"]}, "code": {"000000"}})
	if w.Code != 422 || !strings.Contains(w.Body.String(), "Code stimmt nicht") {
		e.t.Errorf("falscher Code bei der Einrichtung: %d", w.Code)
	}
	// Ein verändertes Zwischenergebnis wird abgewiesen.
	bad := []byte(h["pending"])
	bad[10] ^= 1
	if w := e.do("POST", "/setup/confirm", url.Values{"t": {tok}, "pending": {string(bad)}, "code": {auth.Code(secret, e.now)}}); w.Code != 400 {
		e.t.Errorf("verändertes Zwischenergebnis: %d", w.Code)
	}
	w = e.do("POST", "/setup/confirm", url.Values{"t": {tok}, "pending": {h["pending"]}, "code": {auth.Code(secret, e.now)}},
		"Origin", "https://winfleet.test", "Sec-Fetch-Site", "same-origin")
	codes := regexp.MustCompile(`<li>([a-z2-9]{5}-[a-z2-9]{5})</li>`).FindAllStringSubmatch(w.Body.String(), -1)
	if w.Code != 200 || len(codes) != auth.RecoveryCodeCount {
		e.t.Fatalf("Schritt 3: %d\n%s", w.Code, w.Body.String())
	}
	var out []string
	for _, c := range codes {
		out = append(out, c[1])
	}
	// Der Link ist verbraucht.
	if w := e.do("GET", "/setup?t="+tok, nil); w.Code != http.StatusGone {
		e.t.Errorf("Link nach Einrichtung: %d", w.Code)
	}
	return secret, out
}

func (e *env) login(name, pw, code string) *httptest.ResponseRecorder {
	return e.do("POST", "/login", url.Values{"name": {name}, "password": {pw}, "code": {code}}, "Origin", "https://winfleet.test", "Sec-Fetch-Site", "same-origin")
}

func TestSetupLoginLogout(t *testing.T) {
	e := newEnv(t)
	const pw = "ein sehr langes Passwort"
	secret, codes := e.setup("D.Admin", pw)
	e.srv.Version = "9.8.7"

	if w := e.do("GET", "/", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("ohne Anmeldung: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Die Server-Version sieht nur, wer angemeldet ist.
	if w := e.do("GET", "/login", nil); strings.Contains(w.Body.String(), "9.8.7") {
		t.Error("Server-Version auf der Anmeldeseite")
	}
	// Derselbe Code wie bei der Einrichtung gilt als verbraucht.
	if w := e.login("d.admin", pw, auth.Code(secret, e.now)); w.Code != http.StatusUnauthorized {
		t.Errorf("Code der Einrichtung erneut: %d", w.Code)
	}
	e.now = e.now.Add(30 * time.Second)
	w := e.login(" D.ADMIN ", pw, auth.Code(secret, e.now))
	if w.Code != http.StatusSeeOther || e.jar == "" {
		t.Fatalf("Anmeldung: %d %s", w.Code, w.Body.String())
	}
	w = e.do("GET", "/", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "angemeldet als <strong>d.admin</strong>") {
		t.Fatalf("Übersicht: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `Server <span class="mono">9.8.7</span>`) {
		t.Error("Server-Version fehlt im Menü")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Kopfzeilen: %v", w.Header())
	}
	csrf := hidden(w.Body.String())["csrf"]
	if len(csrf) < 40 {
		t.Fatalf("CSRF-Token fehlt")
	}
	// Abmelden ohne oder mit falschem CSRF-Token scheitert.
	if w := e.do("POST", "/logout", url.Values{"csrf": {"falsch"}}); w.Code != http.StatusForbidden {
		t.Errorf("Abmelden mit falschem Token: %d", w.Code)
	}
	if w := e.do("POST", "/logout", url.Values{"csrf": {csrf}}, "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("Abmelden von fremder Seite: %d", w.Code)
	}
	if w := e.do("POST", "/logout", url.Values{"csrf": {csrf}}, "Origin", "https://boese.example"); w.Code != http.StatusForbidden {
		t.Errorf("Abmelden mit fremdem Origin: %d", w.Code)
	}
	// "Origin: null" ohne Sec-Fetch-Site lässt die Herkunft offen.
	if w := e.do("POST", "/logout", url.Values{"csrf": {csrf}}, "Origin", "null"); w.Code != http.StatusForbidden {
		t.Errorf("Abmelden mit Origin null ohne Sec-Fetch-Site: %d", w.Code)
	}
	if w := e.do("POST", "/logout", url.Values{"csrf": {csrf}}, "Origin", "null", "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("Abmelden mit Origin null von fremder Seite: %d", w.Code)
	}
	tok := e.jar
	if w := e.do("POST", "/logout", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Abmelden: %d", w.Code)
	}
	e.jar = tok
	if w := e.do("GET", "/", nil); w.Code != http.StatusSeeOther {
		t.Errorf("Sitzung nach Abmelden gültig: %d", w.Code)
	}

	// Wiederherstellungscode, nur einmal.
	e.jar = ""
	if w := e.login("d.admin", pw, strings.ToUpper(codes[0])); w.Code != http.StatusSeeOther {
		t.Fatalf("Wiederherstellungscode: %d", w.Code)
	}
	e.jar = ""
	if w := e.login("d.admin", pw, codes[0]); w.Code != http.StatusUnauthorized {
		t.Errorf("Wiederherstellungscode zweimal: %d", w.Code)
	}

	// Inaktivität beendet die Sitzung.
	e.now = e.now.Add(time.Minute)
	e.login("d.admin", pw, auth.Code(secret, e.now))
	e.now = e.now.Add(store.SessionIdle + time.Minute)
	if w := e.do("GET", "/", nil); w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "abgelaufen") {
		t.Errorf("nach Inaktivität: %d %s", w.Code, w.Header().Get("Location"))
	}

	list, _ := e.st.Audit(context.Background(), 50)
	actions := map[string]int{}
	for _, a := range list {
		actions[a.Action]++
	}
	for _, a := range []string{"account.link", "account.create", "login.success", "login.failure", "logout"} {
		if actions[a] == 0 {
			t.Errorf("Audit ohne %s: %v", a, actions)
		}
	}
}

func TestLoginLockout(t *testing.T) {
	e := newEnv(t)
	const pw = "ein sehr langes Passwort"
	secret, _ := e.setup("d.admin", pw)
	e.now = e.now.Add(time.Minute)
	for i := range auth.FreeFailures {
		if w := e.login("d.admin", "falsch-falsch-falsch", auth.Code(secret, e.now)); w.Code != http.StatusUnauthorized ||
			!strings.Contains(w.Body.String(), "Name, Passwort oder Code stimmt nicht") {
			t.Fatalf("Fehlversuch %d: %d", i+1, w.Code)
		}
	}
	// Gesperrt: Auch das richtige Passwort hilft nicht, die Antwort nennt das
	// Ende der Sperre.
	w := e.login("d.admin", pw, auth.Code(secret, e.now))
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Zu viele Fehlversuche") {
		t.Fatalf("Sperre: %d %s", w.Code, w.Body.String())
	}
	// Ein unbekannter Name wird genauso gesperrt (verrät nichts).
	for range auth.FreeFailures {
		e.login("niemand", pw, "123456")
	}
	if w := e.login("niemand", pw, "123456"); w.Code != http.StatusTooManyRequests {
		t.Errorf("unbekannter Name nicht gesperrt: %d", w.Code)
	}
	e.now = e.now.Add(2 * time.Minute)
	if w := e.login("d.admin", pw, auth.Code(secret, e.now)); w.Code != http.StatusSeeOther {
		t.Errorf("nach Ablauf der Sperre: %d", w.Code)
	}
}

func TestStaticAndNotFound(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/static/app.css", nil); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("CSS: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/static/logo.svg", "/static/favicon.svg"} {
		if w := e.do("GET", p, nil); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "image/svg+xml") {
			t.Errorf("%s: %d %s", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := e.do("GET", "/login", nil); !strings.Contains(w.Body.String(), `href="/static/favicon.svg"`) || !strings.Contains(w.Body.String(), `src="/static/logo.svg"`) {
		t.Errorf("Logo oder Favicon fehlt auf der Anmeldeseite")
	}
	if w := e.do("GET", "/gibtsnicht", nil); w.Code != 404 {
		t.Errorf("404: %d", w.Code)
	}
	if w := e.do("GET", "/setup?t=falsch", nil); w.Code != http.StatusGone {
		t.Errorf("falscher Link: %d", w.Code)
	}
	if w := e.do("GET", "/login", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `autocomplete="one-time-code"`) {
		t.Errorf("Anmeldeseite: %d", w.Code)
	}
}
