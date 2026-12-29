// Command webprobe liest auf der Test-VM das Webinterface eines Test-Servers
// (Phase progress in Test-B2Lauf.ps1, A1). Es richtet über einen
// Einrichtungslink ein Probe-Konto ein, meldet sich an und gibt Seiten als
// Text aus. Nur für Test-Server auf diesem Rechner: Das Zertifikat wird nicht
// geprüft, darum lehnt es andere Adressen als localhost ab.
//
//	webprobe login -link https://localhost:8444/setup?t=... -state <datei>
//	webprobe get   -state <datei> -path /pcs/<id> [-section <id>]
//	webprobe post  -state <datei> -from /pcs/<id> -path /pcs/<id>/messen [-field name=wert]
//	webprobe watch -state <datei> -section sicherungen -out <datei.json> -minutes 30
//
// post schickt ein Formular ab: das CSRF-Token kommt von der Seite -from
// (ohne Angabe von -path). Erfolg heißt Weiterleitung.
// watch schreibt jeden neuen Text des Abschnitts und endet, wenn der
// Abschnitt nach dem ersten Text wieder leer ist.
package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/web"
)

type state struct {
	Base   string `json:"base"`
	Cookie string `json:"cookie"`
}

type sample struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

var hc = &http.Client{Timeout: 30 * time.Second,
	Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // nur localhost, siehe checkLocal
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "FEHLER:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("login, get, post oder watch angeben")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	link := fs.String("link", "", "Einrichtungslink")
	name := fs.String("name", "probe", "Name des Kontos (login)")
	file := fs.String("state", "", "Datei mit der Sitzung")
	path := fs.String("path", "/", "Seite")
	section := fs.String("section", "", "nur der Abschnitt mit dieser id")
	out := fs.String("out", "", "Ergebnis von watch")
	minutes := fs.Int("minutes", 30, "Höchstdauer von watch")
	from := fs.String("from", "", "Seite mit dem Formular (post)")
	fields := url.Values{}
	fs.Func("field", "Feld des Formulars als name=wert (post)", func(v string) error {
		k, val, ok := strings.Cut(v, "=")
		if !ok {
			return errors.New("name=wert nötig")
		}
		fields.Add(k, val)
		return nil
	})
	fs.Parse(args[1:])
	if args[0] == "login" {
		st, err := login(*link, *name)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(st)
		return os.WriteFile(*file, b, 0o600)
	}
	var st state
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	switch args[0] {
	case "get":
		t, err := page(st, *path, *section)
		if err == nil {
			fmt.Println(t)
		}
		return err
	case "post":
		to, err := submit(st, *from, *path, fields)
		if err == nil {
			fmt.Println(to)
		}
		return err
	case "watch":
		return watch(st, *path, *section, *out, time.Duration(*minutes)*time.Minute)
	}
	return fmt.Errorf("unbekannt: %s", args[0])
}

func checkLocal(u *url.URL) error {
	if u.Scheme != "https" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return errors.New("nur https://localhost, das Zertifikat wird nicht geprüft")
	}
	return nil
}

var (
	secretRe  = regexp.MustCompile(`class="mono secret">([A-Z2-7 ]+)<`)
	pendingRe = regexp.MustCompile(`name="pending" value="([^"]*)"`)
	tagRe     = regexp.MustCompile(`(?s)<svg.*?</svg>|<[^>]*>`)
)

func login(link, name string) (state, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return state{}, err
	}
	if err := checkLocal(u); err != nil {
		return state{}, err
	}
	st := state{Base: "https://" + u.Host}
	tok, pw := u.Query().Get("t"), rand.Text()
	_, body, err := post(st, "/setup", url.Values{"t": {tok}, "name": {name}, "password": {pw}, "password2": {pw}})
	if err != nil {
		return st, err
	}
	sec, pend := secretRe.FindStringSubmatch(body), pendingRe.FindStringSubmatch(body)
	if sec == nil || pend == nil {
		return st, errors.New("Einrichtung: Seite ohne Geheimnis: " + text(body))
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(sec[1], " ", ""))
	if err != nil {
		return st, err
	}
	resp, body, err := post(st, "/setup/confirm", url.Values{"t": {tok}, "pending": {html.UnescapeString(pend[1])}, "code": {auth.Code(secret, time.Now())}})
	if err != nil {
		return st, err
	}
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("Einrichtung: %d %s", resp.StatusCode, text(body))
	}
	time.Sleep(31 * time.Second) // jeder Code gilt nur einmal
	resp, body, err = post(st, "/login", url.Values{"name": {name}, "password": {pw}, "code": {auth.Code(secret, time.Now())}})
	if err != nil {
		return st, err
	}
	for _, c := range resp.Cookies() {
		if c.Name == web.CookieName {
			st.Cookie = c.Value
		}
	}
	if resp.StatusCode != http.StatusSeeOther || st.Cookie == "" {
		return st, fmt.Errorf("Anmeldung: %d %s", resp.StatusCode, text(body))
	}
	return st, nil
}

func post(st state, path string, form url.Values) (*http.Response, string, error) {
	r, err := http.NewRequest(http.MethodPost, st.Base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", st.Base)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if st.Cookie != "" {
		r.AddCookie(&http.Cookie{Name: web.CookieName, Value: st.Cookie})
	}
	return send(r)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]*)"`)

// submit holt das CSRF-Token und schickt das Formular ab; es liefert das Ziel
// der Weiterleitung.
func submit(st state, from, path string, form url.Values) (string, error) {
	if from == "" {
		from = path
	}
	body, err := fetch(st, from)
	if err != nil {
		return "", err
	}
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		return "", fmt.Errorf("%s: kein Formular", from)
	}
	form.Set("csrf", html.UnescapeString(m[1]))
	resp, body, err := post(st, path, form)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusSeeOther {
		return "", fmt.Errorf("%s: %d %s", path, resp.StatusCode, text(body))
	}
	return resp.Header.Get("Location"), nil
}

func send(r *http.Request) (*http.Response, string, error) {
	resp, err := hc.Do(r)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp, string(b), err
}

func page(st state, path, section string) (string, error) {
	body, err := fetch(st, path)
	if err != nil {
		return "", err
	}
	if section != "" {
		if body, err = cut(body, section); err != nil {
			return "", err
		}
	}
	return text(body), nil
}

func fetch(st state, path string) (string, error) {
	u, err := url.Parse(st.Base)
	if err != nil {
		return "", err
	}
	if err := checkLocal(u); err != nil {
		return "", err
	}
	r, err := http.NewRequest(http.MethodGet, st.Base+path, nil)
	if err != nil {
		return "", err
	}
	r.AddCookie(&http.Cookie{Name: web.CookieName, Value: st.Cookie})
	resp, body, err := send(r)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %d", path, resp.StatusCode)
	}
	return body, nil
}

// cut liefert den Inhalt des Elements div oder section mit der id.
func cut(body, id string) (string, error) {
	m := regexp.MustCompile(`<(div|section) [^>]*id="` + regexp.QuoteMeta(id) + `"[^>]*>`).FindStringSubmatchIndex(body)
	if m == nil {
		return "", fmt.Errorf("Abschnitt %s fehlt", id)
	}
	name, rest, depth := body[m[2]:m[3]], body[m[1]:], 1
	for _, t := range regexp.MustCompile(`</?`+name+`\b`).FindAllStringIndex(rest, -1) {
		if rest[t[0]+1] == '/' {
			depth--
		} else {
			depth++
		}
		if depth == 0 {
			return rest[:t[0]], nil
		}
	}
	return "", fmt.Errorf("Abschnitt %s nicht geschlossen", id)
}

func text(body string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(body, " "))), " ")
}

func watch(st state, path, section, out string, max time.Duration) error {
	var got []sample
	save := func() error {
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o600)
	}
	for end := time.Now().Add(max); time.Now().Before(end); time.Sleep(5 * time.Second) {
		t, err := page(st, path, section)
		if err != nil {
			return err
		}
		if t == "" {
			if len(got) > 0 {
				return save()
			}
			continue
		}
		if len(got) == 0 || got[len(got)-1].Text != t {
			got = append(got, sample{time.Now(), t})
			if err := save(); err != nil {
				return err
			}
		}
	}
	return errors.New("Zeit abgelaufen")
}
