package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"rsc.io/qr"
)

// Einrichtung eines Kontos über einen einmaligen Link, in drei Schritten:
//  1. Name und Passwort.
//  2. TOTP in der App einrichten und mit einem Code bestätigen.
//  3. Wiederherstellungscodes, einmalig angezeigt.
//
// Zwischen Schritt 1 und 2 hält der Server nichts fest: Name, Passwort-Hash
// und TOTP-Geheimnis reisen verschlüsselt und an den Link gebunden im
// Formular. Erst die Bestätigung legt das Konto an und verbraucht den Link.

const pendingTTL = 15 * time.Minute

type pending struct {
	Name   string `json:"n"`
	Hash   string `json:"h"`
	Secret []byte `json:"s"`
	Exp    int64  `json:"e"`
}

func pendingAAD(token string) []byte {
	return append([]byte("setup:"), auth.HashToken(token)...)
}

type setupData struct {
	Token   string
	Name    string
	Step    int
	Pending string
	QR      template.URL
	Secret  string
	URI     string
	Codes   []string
}

func (s *Server) setupLinkOK(w http.ResponseWriter, r *http.Request, token string) bool {
	err := s.Store.CheckSetupLink(r.Context(), token, s.Now())
	if errors.Is(err, store.ErrSetupLinkInvalid) || token == "" {
		s.renderError(w, r, http.StatusGone, textSetupInvalid)
		return false
	}
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	return true
}

func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("t")
	if !s.setupLinkOK(w, r, tok) {
		return
	}
	s.render(w, r, http.StatusOK, "setup.html", page{Title: "Konto einrichten", Data: setupData{Token: tok, Step: 1}})
}

func (s *Server) postSetup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, textSetupInvalid)
		return
	}
	tok := r.PostFormValue("t")
	if !s.setupLinkOK(w, r, tok) {
		return
	}
	d := setupData{Token: tok, Step: 1, Name: r.PostFormValue("name")}
	again := func(msg string) {
		s.render(w, r, http.StatusUnprocessableEntity, "setup.html", page{Title: "Konto einrichten", Error: msg, Data: d})
	}
	name, err := store.NormalizeUserName(d.Name)
	if err != nil {
		again(err.Error())
		return
	}
	d.Name = name
	pw := r.PostFormValue("password")
	if err := auth.CheckPasswordPolicy(name, pw); err != nil {
		again(err.Error())
		return
	}
	if pw != r.PostFormValue("password2") {
		again(textSetupMismatch)
		return
	}
	if _, err := s.Store.UserForLogin(r.Context(), name); err == nil {
		again(textSetupTaken)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err)
		return
	}
	hash, err := auth.HashPassword(r.Context(), pw)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := pending{Name: name, Hash: hash, Secret: secret, Exp: s.Now().Add(pendingTTL).Unix()}
	s.renderStep2(w, r, tok, p, http.StatusOK, "")
}

func (s *Server) renderStep2(w http.ResponseWriter, r *http.Request, tok string, p pending, status int, msg string) {
	plain, _ := json.Marshal(p)
	sealed, err := s.Box.Seal(plain, pendingAAD(tok))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uri := auth.OTPAuthURI(s.Issuer, p.Name, p.Secret)
	d := setupData{Token: tok, Step: 2, Name: p.Name, Pending: base64.RawURLEncoding.EncodeToString(sealed),
		Secret: auth.SecretText(p.Secret), URI: uri}
	if code, err := qr.Encode(uri, qr.M); err == nil {
		code.Scale = 6
		d.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
	}
	s.render(w, r, status, "setup.html", page{Title: "Konto einrichten", Error: msg, Data: d})
}

func (s *Server) postSetupConfirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, textSetupInvalid)
		return
	}
	tok := r.PostFormValue("t")
	if !s.setupLinkOK(w, r, tok) {
		return
	}
	now := s.Now()
	sealed, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("pending"))
	var p pending
	if err == nil {
		var plain []byte
		if plain, err = s.Box.Open(sealed, pendingAAD(tok)); err == nil {
			err = json.Unmarshal(plain, &p)
		}
	}
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, textSetupInvalid)
		return
	}
	if now.Unix() > p.Exp {
		s.renderError(w, r, http.StatusGone, textSetupExpired)
		return
	}
	step, ok := auth.VerifyTOTP(p.Secret, r.PostFormValue("code"), now, 0)
	if !ok {
		s.renderStep2(w, r, tok, p, http.StatusUnprocessableEntity, textSetupCode)
		return
	}
	codes, err := auth.NewRecoveryCodes()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	secret, err := s.Box.Seal(p.Secret, store.TOTPAAD(p.Name))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_, err = s.Store.CreateUser(r.Context(), tok, store.NewUser{Name: p.Name, PasswordHash: p.Hash, SealedSecret: secret,
		TOTPStep: step, RecoveryHashes: hashes}, clientIP(r), now)
	switch {
	case errors.Is(err, store.ErrNameTaken):
		s.render(w, r, http.StatusConflict, "setup.html", page{Title: "Konto einrichten", Error: textSetupTaken,
			Data: setupData{Token: tok, Step: 1}})
		return
	case errors.Is(err, store.ErrSetupLinkInvalid):
		s.renderError(w, r, http.StatusGone, textSetupInvalid)
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.Log.Info("Konto angelegt", "name", p.Name, "ip", clientIP(r))
	s.render(w, r, http.StatusOK, "setup.html", page{Title: "Konto eingerichtet", Data: setupData{Step: 3, Name: p.Name, Codes: codes}})
}
