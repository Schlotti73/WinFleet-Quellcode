package web

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	p := page{Title: "Anmelden"}
	switch {
	case r.URL.Query().Has("abgelaufen"):
		p.Message = textLoginExpired
	case r.URL.Query().Has("abgemeldet"):
		p.Message = textLoggedOut
	}
	s.render(w, r, http.StatusOK, "login.html", p)
}

// postLogin prüft Name, Passwort und den zweiten Faktor in einem Schritt.
// Es gibt keinen halb angemeldeten Zustand, und die Antwort verrät nicht,
// welcher Teil falsch war.
func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, textLoginFailed)
		return
	}
	ctx := r.Context()
	now := s.Now()
	ip := clientIP(r)
	name, nameErr := store.NormalizeUserName(r.PostFormValue("name"))
	if nameErr != nil {
		name = "-ungültig-"
	}
	password := r.PostFormValue("password")
	code := r.PostFormValue("code")
	failed := func(reason string) {
		if err := s.Store.LoginFailure(ctx, name, ip, reason, now); err != nil {
			s.fail(w, r, err)
			return
		}
		s.Log.Warn("Anmeldung fehlgeschlagen", "name", name, "ip", ip, "grund", reason)
		s.render(w, r, http.StatusUnauthorized, "login.html", page{Title: "Anmelden", Error: textLoginFailed, Data: loginForm{Name: name}})
	}

	nameKey, ipKey := store.ThrottleKeys(name, ip)
	until, err := s.Store.LockedUntil(ctx, now, nameKey, ipKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !until.IsZero() {
		if err := s.Store.LoginBlocked(ctx, name, ip, until, now); err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, r, http.StatusTooManyRequests, "login.html", page{Title: "Anmelden",
			Error: fmt.Sprintf(textLoginLocked, until.Local().Format("15:04:05")), Data: loginForm{Name: name}})
		return
	}

	u, err := s.Store.UserForLogin(ctx, name)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err)
		return
	}
	// Auch für unbekannte Konten wird ein Hash berechnet (gleiche Laufzeit).
	pwOK, err := auth.VerifyPassword(ctx, u.PasswordHash, password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch {
	case nameErr != nil || !known:
		failed("unbekanntes Konto")
		return
	case !pwOK:
		failed("Passwort falsch")
		return
	case u.Disabled:
		failed("Konto deaktiviert")
		return
	}

	secret, err := s.Box.Open(u.SealedSecret, store.TOTPAAD(u.Name))
	if err != nil {
		// Falscher totp.key oder veränderte Datenbank: nicht als Fehlversuch
		// des Nutzers werten, sondern laut melden.
		s.fail(w, r, fmt.Errorf("TOTP-Geheimnis von %s nicht lesbar (passt totp.key zur Datenbank?): %w", u.Name, err))
		return
	}
	var factor store.SecondFactor
	if auth.LooksLikeTOTP(code) {
		step, ok := auth.VerifyTOTP(secret, code, now, u.LastStep)
		if !ok {
			failed("TOTP-Code falsch oder schon verwendet")
			return
		}
		factor.TOTPStep = step
	} else {
		h := auth.HashRecoveryCode(code)
		ok, err := s.Store.RecoveryCodeValid(ctx, u.ID, h)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !ok {
			failed("Wiederherstellungscode falsch oder verbraucht")
			return
		}
		factor.RecoveryHash = h
	}

	tok, _, err := s.Store.LoginSuccess(ctx, u, factor, ip, r.UserAgent(), now)
	if errors.Is(err, store.ErrCodeUsed) {
		failed("Code gleichzeitig verwendet")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.Log.Info("Anmeldung", "name", u.Name, "ip", ip, "wiederherstellungscode", factor.RecoveryHash != nil)
	setCookie(w, tok)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type loginForm struct{ Name string }

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r)
	if err := s.Store.Logout(r.Context(), sess.token, actor(r), s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	clearCookie(w)
	http.Redirect(w, r, "/login?abgemeldet=1", http.StatusSeeOther)
}
