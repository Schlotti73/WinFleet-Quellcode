// Package notify schickt Benachrichtigungen per Mail (I15): eine Mail je
// neuem Problem, keine Wiederholung, solange es besteht, und eine Mail,
// wenn es behoben ist. Eingerichtet wird nur über die Kommandozeile; das
// Passwort liegt als Datei im geschützten Datenordner.
//
// Mails enthalten nur Problem, PC-Name und Link, keine Dateinamen und
// keine Pfade.
package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Dateien im Datenordner. Einrichtung und Passwort kommen mit in die
// .wfbak, der Stand nicht.
const (
	ConfigFile = "notify/mail.json"
	PassFile   = "notify/mail.pass"
	StateFile  = "notify/state.json"
)

// RetryAfter: So lange wartet der nächste Versuch nach einem Fehler beim
// Senden.
const RetryAfter = time.Hour

// Sicherheit der Verbindung.
const (
	SecStartTLS = "starttls" // Port 587 und 25
	SecTLS      = "tls"      // Port 465
	SecNone     = "none"     // nur ohne Anmeldung oder an localhost
)

// ErrNotConfigured: Es ist keine Mail eingerichtet.
var ErrNotConfigured = errors.New("keine Mail eingerichtet (winfleet-server notify-mail -server … -from … -to …)")

// Config ist die Einrichtung (notify-mail).
type Config struct {
	Server   string   `json:"server"` // host:port
	Security string   `json:"security"`
	User     string   `json:"user,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	Link     string   `json:"link,omitempty"` // Adresse des Webinterface, leer heißt die des Dienstes
}

// Validate prüft die Einrichtung.
func (c Config) Validate() error {
	host, port, err := net.SplitHostPort(c.Server)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("-server %q: erwartet name:port", c.Server)
	}
	switch c.Security {
	case SecStartTLS, SecTLS:
	case SecNone:
		if c.User != "" && !isLocal(host) {
			return errors.New("ohne Verschlüsselung keine Anmeldung, außer an localhost")
		}
	default:
		return fmt.Errorf("-security %q: starttls, tls oder none", c.Security)
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fmt.Errorf("-from %q: %w", c.From, err)
	}
	if len(c.To) == 0 {
		return errors.New("-to fehlt")
	}
	for _, to := range c.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("-to %q: %w", to, err)
		}
	}
	if c.Link != "" && !strings.HasPrefix(c.Link, "https://") {
		return fmt.Errorf("-link %q: erwartet https://…", c.Link)
	}
	return nil
}

// DefaultSecurity wählt die Sicherheit nach dem Port.
func DefaultSecurity(server string) string {
	if _, port, err := net.SplitHostPort(server); err == nil && port == "465" {
		return SecTLS
	}
	return SecStartTLS
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func p(data, name string) string { return filepath.Join(data, filepath.FromSlash(name)) }

// LoadConfig liest die Einrichtung.
func LoadConfig(data string) (Config, error) {
	var c Config
	b, err := os.ReadFile(p(data, ConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return c, ErrNotConfigured
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	return c, c.Validate()
}

// SaveConfig schreibt die Einrichtung und, wenn pass nicht nil ist, das
// Passwort. Ohne Anmeldung wird ein altes Passwort gelöscht.
func SaveConfig(data string, c Config, pass []byte) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if c.User == "" {
		if err := os.Remove(p(data, PassFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if pass != nil {
		if err := writeFile(p(data, PassFile), pass); err != nil {
			return err
		}
	}
	return writeFile(p(data, ConfigFile), append(b, '\n'))
}

// Remove schaltet die Mail ab: Einrichtung, Passwort und Stand weg.
func Remove(data string) error {
	var errs []error
	for _, n := range []string{ConfigFile, PassFile, StateFile} {
		if err := os.Remove(p(data, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// LoadPass liest das Passwort; ohne Anmeldung nil.
func LoadPass(data string, c Config) ([]byte, error) {
	if c.User == "" {
		return nil, nil
	}
	b, err := os.ReadFile(p(data, PassFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("Passwort der Mail fehlt: notify-mail erneut einrichten")
	}
	return bytes.TrimRight(b, "\r\n"), err
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".neu"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Mail ist eine Nachricht.
type Mail struct {
	Subject string
	Body    string
}

// Send schickt eine Mail an alle Empfänger.
func Send(ctx context.Context, c Config, pass []byte, m Mail, now time.Time) error {
	host, _, _ := net.SplitHostPort(c.Server)
	d := net.Dialer{Timeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var conn net.Conn
	var err error
	if c.Security == SecTLS {
		td := tls.Dialer{NetDialer: &d, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
		conn, err = td.DialContext(ctx, "tcp", c.Server)
	} else {
		conn, err = d.DialContext(ctx, "tcp", c.Server)
	}
	if err != nil {
		return fmt.Errorf("Verbindung zu %s: %w", c.Server, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("SMTP: %w", err)
	}
	defer cl.Close()
	if err := cl.Hello(helloName()); err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}
	if c.Security == SecStartTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("der Mailserver bietet kein STARTTLS an (-security tls oder none)")
		}
		if err := cl.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if c.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.User, string(pass), host)); err != nil {
			return fmt.Errorf("Anmeldung: %w", err)
		}
	}
	from, _ := mail.ParseAddress(c.From)
	if err := cl.Mail(from.Address); err != nil {
		return fmt.Errorf("Absender: %w", err)
	}
	for _, to := range c.To {
		a, _ := mail.ParseAddress(to)
		if err := cl.Rcpt(a.Address); err != nil {
			return fmt.Errorf("Empfänger %s: %w", a.Address, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := w.Write(message(c, m, now)); err != nil {
		w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("Mail nicht angenommen: %w", err)
	}
	return cl.Quit()
}

func helloName() string {
	if h, err := os.Hostname(); err == nil && h != "" && !strings.ContainsAny(h, " \r\n") {
		return h
	}
	return "localhost"
}

// message baut die Mail mit Kopfzeilen, Text als quoted-printable.
func message(c Config, m Mail, now time.Time) []byte {
	var b bytes.Buffer
	from, _ := mail.ParseAddress(c.From)
	id := make([]byte, 12)
	rand.Read(id)
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", from.String())
	h("To", strings.Join(c.To, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", now.Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id)+"@winfleet>")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	qp.Write([]byte(strings.ReplaceAll(m.Body, "\n", "\r\n")))
	qp.Close()
	b.WriteString("\r\n")
	return b.Bytes()
}

// Problem ist ein Befund, über den eine Mail geht. Key bleibt gleich,
// solange das Problem besteht; Text und PC stehen in der Mail.
type Problem struct {
	Key  string
	Text string
	PC   string // Name des PCs, leer für den Server
}

// Entry ist ein Problem im Stand.
type Entry struct {
	Text     string    `json:"text"`
	PC       string    `json:"pc,omitempty"`
	Since    time.Time `json:"since"`
	Sent     bool      `json:"sent,omitempty"`     // Mail über das Problem ist raus
	Resolved bool      `json:"resolved,omitempty"` // behoben, Mail darüber steht aus
}

// State ist der Stand der Benachrichtigung.
type State struct {
	Failed   time.Time        `json:"failed,omitzero"` // letzter Fehler beim Senden
	Error    string           `json:"error,omitempty"`
	Problems map[string]Entry `json:"problems"`
}

// LoadState liest den Stand.
func LoadState(data string) (State, error) {
	st := State{Problems: map[string]Entry{}}
	b, err := os.ReadFile(p(data, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return State{Problems: map[string]Entry{}}, fmt.Errorf("%s: %w", StateFile, err)
	}
	if st.Problems == nil {
		st.Problems = map[string]Entry{}
	}
	return st, nil
}

func saveState(data string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p(data, StateFile), append(b, '\n'))
}

// Reconcile gleicht den Stand an die aktuellen Probleme an. Ein Problem,
// das verschwindet, bevor eine Mail darüber raus ist, löst keine Mail aus.
func Reconcile(st *State, current []Problem, now time.Time) {
	seen := map[string]bool{}
	for _, pr := range current {
		seen[pr.Key] = true
		e, ok := st.Problems[pr.Key]
		switch {
		case !ok:
			st.Problems[pr.Key] = Entry{Text: pr.Text, PC: pr.PC, Since: now}
		case e.Resolved:
			e.Resolved = false // wieder da, bevor „behoben“ raus war
			st.Problems[pr.Key] = e
		}
	}
	for key, e := range st.Problems {
		if seen[key] {
			continue
		}
		if e.Sent {
			e.Resolved = true
			st.Problems[key] = e
		} else {
			delete(st.Problems, key)
		}
	}
}

// Pending liefert die ausstehenden Mails nach Schlüssel, sortiert.
func Pending(st State, link string) (keys []string, mails []Mail) {
	for _, key := range slices.Sorted(maps.Keys(st.Problems)) {
		e := st.Problems[key]
		switch {
		case e.Resolved:
			keys, mails = append(keys, key), append(mails, mailFor(e, true, link))
		case !e.Sent:
			keys, mails = append(keys, key), append(mails, mailFor(e, false, link))
		}
	}
	return keys, mails
}

func mailFor(e Entry, resolved bool, link string) Mail {
	subject := "WinFleet: " + e.Text
	if resolved {
		subject = "WinFleet: behoben: " + e.Text
	}
	if e.PC != "" {
		subject += " (" + e.PC + ")"
	}
	var b strings.Builder
	if resolved {
		fmt.Fprintf(&b, "Behoben: %s\n", e.Text)
	} else {
		fmt.Fprintf(&b, "Problem: %s\n", e.Text)
	}
	if e.PC != "" {
		fmt.Fprintf(&b, "PC: %s\n", e.PC)
	}
	fmt.Fprintf(&b, "Seit: %s\n", e.Since.Local().Format("02.01.2006 15:04"))
	if link != "" {
		fmt.Fprintf(&b, "\n%s\n", link)
	}
	b.WriteString("\nDiese Mail kommt einmal je Problem und einmal, wenn es behoben ist.\n")
	return Mail{Subject: subject, Body: b.String()}
}

// Run gleicht den Stand an, schickt die ausstehenden Mails und speichert.
// Nach einem Fehler beim Senden wartet es RetryAfter; was nicht raus ist,
// bleibt ausstehend.
func Run(ctx context.Context, data string, current []Problem, link string, now time.Time, send func(Mail) error) (sent []Mail, err error) {
	st, err := LoadState(data)
	if err != nil {
		return nil, err
	}
	Reconcile(&st, current, now)
	keys, mails := Pending(st, link)
	if len(mails) == 0 {
		st.Failed, st.Error = time.Time{}, "" // nichts steht aus
	} else if st.Failed.IsZero() || now.Sub(st.Failed) >= RetryAfter {
		for i, m := range mails {
			if ctx.Err() != nil {
				break
			}
			if err = send(m); err != nil {
				st.Failed, st.Error = now, err.Error()
				break
			}
			sent = append(sent, m)
			st.Failed, st.Error = time.Time{}, ""
			e := st.Problems[keys[i]]
			if e.Resolved {
				delete(st.Problems, keys[i])
			} else {
				e.Sent = true
				st.Problems[keys[i]] = e
			}
		}
	}
	if serr := saveState(data, st); serr != nil {
		return sent, errors.Join(err, serr)
	}
	return sent, err
}
