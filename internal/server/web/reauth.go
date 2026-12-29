package web

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Erneute Bestätigung mit dem Passwort (I16). Heikle Aktionen der
// Datensicherung fragen das Passwort erneut ab, nicht den TOTP-Code. Danach
// fragt WinFleet 5 Minuten lang nicht erneut. Der Stand liegt nur im
// Speicher: Ein Neustart des Dienstes fragt eben noch einmal.

// ReauthValid ist, wie lange eine Bestätigung gilt.
const ReauthValid = 5 * time.Minute

// reauthField ist das Feld mit dem Passwort; es geht nie in die
// versteckten Felder der Rückfrage.
const reauthField = "reauth_passwort"

// reauthMap hält je Sitzung (Hash des Tokens) den Zeitpunkt der letzten
// Bestätigung.
type reauthMap struct {
	mu sync.Mutex
	at map[string]time.Time
}

func sessionKey(token string) string { return hex.EncodeToString(auth.HashToken(token)) }

func (m *reauthMap) valid(token string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.at[sessionKey(token)]
	return ok && !now.Before(t) && now.Sub(t) < ReauthValid
}

func (m *reauthMap) mark(token string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.at == nil {
		m.at = map[string]time.Time{}
	}
	for k, t := range m.at {
		if now.Sub(t) >= ReauthValid {
			delete(m.at, k)
		}
	}
	m.at[sessionKey(token)] = now
}

// reauthForm sind die Daten der Rückfrage.
type reauthForm struct {
	What   string // was bestätigt wird, etwa „Sicherung abschalten“
	Action string // dieselbe Adresse wie das ursprüngliche Formular
	Cancel string
	Fields []reauthValue
}

type reauthValue struct{ Name, Value string }

// confirmPassword meldet true, wenn die Aktion weiterlaufen darf: Die
// Sitzung hat das Passwort in den letzten 5 Minuten bestätigt, oder das
// Formular bringt es richtig mit. Sonst hat es die Rückfrage (oder einen
// Fehler) schon geschrieben. Die Rückfrage schickt alle Felder des
// Formulars unverändert wieder an dieselbe Adresse. what steht in der
// Rückfrage und im Audit-Log („bestätigt per Passwort“).
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, what, cancel string) bool {
	sess, ok := sessionFrom(r)
	if !ok {
		s.renderStale(w, r)
		return false
	}
	now := s.Now()
	if s.reauth.valid(sess.token, now) {
		return true
	}
	form := reauthForm{What: what, Action: r.URL.RequestURI(), Cancel: cancel}
	keys := make([]string, 0, len(r.PostForm))
	for k := range r.PostForm {
		if k != "csrf" && k != reauthField {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range r.PostForm[k] {
			form.Fields = append(form.Fields, reauthValue{k, v})
		}
	}
	if !r.PostForm.Has(reauthField) {
		s.render(w, r, http.StatusOK, "reauth.html", page{Title: "Passwort bestätigen", Data: form})
		return false
	}
	ctx := r.Context()
	ip := clientIP(r)
	nameKey, ipKey := store.ThrottleKeys(sess.UserName, ip)
	until, err := s.Store.LockedUntil(ctx, now, nameKey, ipKey)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !until.IsZero() {
		s.render(w, r, http.StatusTooManyRequests, "reauth.html", page{Title: "Passwort bestätigen",
			Error: fmt.Sprintf(textLoginLocked, until.Local().Format("15:04:05")), Data: form})
		return false
	}
	u, err := s.Store.UserForLogin(ctx, sess.UserName)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err)
		return false
	}
	good, err := auth.VerifyPassword(ctx, u.PasswordHash, r.PostForm.Get(reauthField))
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !good || u.Disabled {
		// Zählt wie ein Fehlversuch bei der Anmeldung, mit derselben Sperre.
		if err := s.Store.LoginFailure(ctx, sess.UserName, ip, "Passwort falsch bei Bestätigung: "+what, now); err != nil {
			s.fail(w, r, err)
			return false
		}
		s.Log.Warn("Bestätigung mit Passwort fehlgeschlagen", "name", sess.UserName, "ip", ip, "aktion", what)
		s.render(w, r, http.StatusUnauthorized, "reauth.html", page{Title: "Passwort bestätigen", Error: "Passwort falsch.", Data: form})
		return false
	}
	if err := s.Store.Record(ctx, actor(r), "auth.reauth", "user:"+sess.UserName, "bestätigt per Passwort: "+what, now); err != nil {
		s.fail(w, r, err)
		return false
	}
	s.reauth.mark(sess.token, now)
	return true
}
