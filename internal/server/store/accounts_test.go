package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
)

func newUser(t *testing.T, s *Store, name string) (LoginUser, []string) {
	t.Helper()
	tok, _, err := s.CreateSetupLink(ctx, cli, time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	codes, _ := auth.NewRecoveryCodes()
	var hashes [][]byte
	for _, c := range codes {
		hashes = append(hashes, auth.HashRecoveryCode(c))
	}
	if _, err := s.CreateUser(ctx, tok, NewUser{Name: name, PasswordHash: "$argon2id$x", SealedSecret: []byte("s"),
		TOTPStep: 100, RecoveryHashes: hashes}, "10.0.0.1", t0); err != nil {
		t.Fatal(err)
	}
	u, err := s.UserForLogin(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	return u, codes
}

func TestSetupLinkOnce(t *testing.T) {
	s := open(t)
	tok, exp, err := s.CreateSetupLink(ctx, Actor{User: "start"}, time.Hour, t0)
	if err != nil || !exp.Equal(t0.Add(time.Hour)) {
		t.Fatal(err)
	}
	if err := s.CheckSetupLink(ctx, tok, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckSetupLink(ctx, tok, t0.Add(2*time.Hour)); !errors.Is(err, ErrSetupLinkInvalid) {
		t.Errorf("abgelaufen: %v", err)
	}
	u := NewUser{Name: "d.admin", PasswordHash: "h", SealedSecret: []byte("s")}
	if _, err := s.CreateUser(ctx, tok, u, "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, tok, NewUser{Name: "zweiter", PasswordHash: "h", SealedSecret: []byte("s")}, "", t0); !errors.Is(err, ErrSetupLinkInvalid) {
		t.Errorf("Link zweimal benutzt: %v", err)
	}
	tok2, _, _ := s.CreateSetupLink(ctx, cli, time.Hour, t0)
	if _, err := s.CreateUser(ctx, tok2, u, "", t0); !errors.Is(err, ErrNameTaken) {
		t.Errorf("doppelter Name: %v", err)
	}
	// Der Link bleibt nach dem Fehlschlag nutzbar.
	if err := s.CheckSetupLink(ctx, tok2, t0); err != nil {
		t.Errorf("Link nach Fehlschlag verbraucht: %v", err)
	}
	if _, err := s.CreateUser(ctx, tok2, NewUser{Name: "Gross", PasswordHash: "h", SealedSecret: []byte("s")}, "", t0); err == nil {
		t.Error("Name mit Großbuchstaben angenommen")
	}
	if n, _ := s.CountUsers(ctx); n != 1 {
		t.Errorf("%d Konten", n)
	}
	list, _ := s.Audit(ctx, 10)
	created := 0
	for _, e := range list {
		if e.Action == "account.create" && e.Actor == "d.admin" && e.Detail != "" {
			created++
		}
	}
	if created != 1 {
		t.Errorf("Audit: %+v", list)
	}
}

func TestUserNames(t *testing.T) {
	for in, want := range map[string]string{" D.Admin ": "d.admin", "it-team_2": "it-team_2", "a": "", ".x": "", "ä.b": "", "a b": ""} {
		got, err := NormalizeUserName(in)
		if (want == "") != (err != nil) || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestLoginThrottle(t *testing.T) {
	s := open(t)
	nameKey, ipKey := ThrottleKeys("niemand", "10.0.0.9")
	now := t0
	for i := range auth.FreeFailures {
		if until, _ := s.LockedUntil(ctx, now, nameKey, ipKey); !until.IsZero() {
			t.Fatalf("nach %d Fehlversuchen schon gesperrt", i)
		}
		if err := s.LoginFailure(ctx, "niemand", "10.0.0.9", "unbekannt", now); err != nil {
			t.Fatal(err)
		}
	}
	until, _ := s.LockedUntil(ctx, now, nameKey, ipKey)
	if !until.Equal(now.Add(time.Minute)) {
		t.Fatalf("Sperre bis %v", until)
	}
	// Auch unbekannte Namen werden gesperrt, damit die Sperre nichts verrät.
	now = now.Add(2 * time.Minute)
	if until, _ := s.LockedUntil(ctx, now, nameKey); !until.IsZero() {
		t.Error("Sperre nicht abgelaufen")
	}
	s.LoginFailure(ctx, "niemand", "10.0.0.9", "unbekannt", now)
	if until, _ := s.LockedUntil(ctx, now, nameKey); !until.Equal(now.Add(2 * time.Minute)) {
		t.Errorf("Sperre wächst nicht: %v", until)
	}
	// Nach einem Tag Ruhe beginnt die Zählung neu.
	now = now.Add(25 * time.Hour)
	s.LoginFailure(ctx, "niemand", "10.0.0.9", "unbekannt", now)
	if until, _ := s.LockedUntil(ctx, now, nameKey); !until.IsZero() {
		t.Error("Zählung nach einem Tag nicht neu")
	}
}

func TestLoginSuccessAndSession(t *testing.T) {
	s := open(t)
	u, codes := newUser(t, s, "d.admin")
	s.LoginFailure(ctx, "d.admin", "10.0.0.1", "passwort", t0)

	// Ein alter TOTP-Schritt gilt als verbraucht.
	if _, _, err := s.LoginSuccess(ctx, u, SecondFactor{TOTPStep: 100}, "10.0.0.1", "ua", t0); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("verbrauchter Schritt: %v", err)
	}
	tok, sess, err := s.LoginSuccess(ctx, u, SecondFactor{TOTPStep: 101}, "10.0.0.1", "ua", t0)
	if err != nil || sess.UserName != "d.admin" || len(sess.CSRF) < 40 {
		t.Fatal(sess, err)
	}
	if n, _ := s.LockedUntil(ctx, t0); !n.IsZero() {
		t.Error("Zähler nicht zurückgesetzt")
	}
	var failures int
	s.r.QueryRow(`SELECT count(*) FROM login_throttle`).Scan(&failures)
	if failures != 0 {
		t.Errorf("%d Zähler übrig", failures)
	}

	got, err := s.SessionByToken(ctx, tok, t0.Add(10*time.Minute))
	if err != nil || got.CSRF != sess.CSRF {
		t.Fatal(got, err)
	}
	// Ablauf: 30 Minuten nach der letzten Aktivität. Nachsehen verlängert nicht.
	if want := t0.Add(10*time.Minute + SessionIdle); !got.Expires.Equal(want) {
		t.Errorf("Ablauf %v, erwartet %v", got.Expires, want)
	}
	if p, err := s.PeekSession(ctx, tok, t0.Add(20*time.Minute)); err != nil || !p.Expires.Equal(got.Expires) {
		t.Errorf("Nachsehen: %v %v", p.Expires, err)
	}
	if _, err := s.SessionByToken(ctx, "falsch", t0); !errors.Is(err, ErrNotFound) {
		t.Error("falsches Token angenommen")
	}
	// Aktiv halten bis kurz vor dem Höchstalter, dann endet sie trotzdem.
	at := t0
	for at.Before(t0.Add(SessionMax - 20*time.Minute)) {
		at = at.Add(20 * time.Minute)
		if _, err := s.SessionByToken(ctx, tok, at); err != nil {
			t.Fatalf("Sitzung bei %v beendet: %v", at.Sub(t0), err)
		}
	}
	// Kurz vor dem Höchstalter begrenzt es den Ablauf.
	if p, err := s.PeekSession(ctx, tok, at); err != nil || !p.Expires.Equal(t0.Add(SessionMax)) {
		t.Errorf("Ablauf am Höchstalter: %v %v", p.Expires, err)
	}
	if _, err := s.SessionByToken(ctx, tok, t0.Add(SessionMax+time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Error("Sitzung über Höchstalter hinaus gültig")
	}

	// Inaktivität und Abmelden.
	u, _ = s.UserForLogin(ctx, "d.admin")
	tok2, _, err := s.LoginSuccess(ctx, u, SecondFactor{RecoveryHash: auth.HashRecoveryCode(codes[3])}, "10.0.0.1", "ua", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoginSuccess(ctx, u, SecondFactor{RecoveryHash: auth.HashRecoveryCode(codes[3])}, "10.0.0.1", "ua", t0); !errors.Is(err, ErrCodeUsed) {
		t.Errorf("Wiederherstellungscode zweimal: %v", err)
	}
	if ok, _ := s.RecoveryCodeValid(ctx, u.ID, auth.HashRecoveryCode(codes[4])); !ok {
		t.Error("unbenutzter Code ungültig")
	}
	if _, err := s.SessionByToken(ctx, tok2, t0.Add(SessionIdle+time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Error("Sitzung nach Inaktivität gültig")
	}
	tok3, _, _ := s.LoginSuccess(ctx, u, SecondFactor{TOTPStep: 200}, "10.0.0.1", "ua", t0)
	if err := s.Logout(ctx, tok3, Actor{User: "d.admin", IP: "10.0.0.1"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByToken(ctx, tok3, t0); !errors.Is(err, ErrNotFound) {
		t.Error("Sitzung nach Abmelden gültig")
	}
	list, _ := s.Audit(ctx, 20)
	actions := map[string]int{}
	for _, e := range list {
		actions[e.Action]++
	}
	if actions["login.success"] != 3 || actions["login.failure"] != 1 || actions["logout"] != 1 {
		t.Errorf("Audit: %v", actions)
	}
	if err := s.PurgeExpired(ctx, t0.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestUserDisable(t *testing.T) {
	s := open(t)
	u, _ := newUser(t, s, "d.admin")
	tok, _, err := s.LoginSuccess(ctx, u, SecondFactor{TOTPStep: 101}, "10.0.0.1", "ua", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, cli, "d.admin", true, "Gerät verloren", t0); err != nil {
		t.Fatal(err)
	}
	// Die Sitzung endet sofort, nicht erst beim nächsten Aufräumen.
	if _, err := s.SessionByToken(ctx, tok, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Sitzung nach Sperre: %v", err)
	}
	lu, err := s.UserForLogin(ctx, "d.admin")
	if err != nil || !lu.Disabled {
		t.Errorf("Konto nicht gesperrt: %+v %v", lu, err)
	}
	list, err := s.ListUsers(ctx)
	if err != nil || len(list) != 1 || list[0].Disabled.IsZero() || list[0].Sessions != 0 {
		t.Errorf("Liste: %+v %v", list, err)
	}
	// Ein zweites Sperren ändert nichts und schreibt keinen Eintrag.
	if err := s.SetUserDisabled(ctx, cli, "d.admin", true, "", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, cli, "d.admin", false, "", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if lu, _ := s.UserForLogin(ctx, "d.admin"); lu.Disabled {
		t.Error("Konto nach Freigabe noch gesperrt")
	}
	if err := s.SetUserDisabled(ctx, cli, "unbekannt", true, "", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbekanntes Konto: %v", err)
	}
	entries, _ := s.Audit(ctx, 20)
	var got []string
	for _, e := range entries {
		if e.Action == "account.disable" || e.Action == "account.enable" {
			got = append(got, e.Action+" "+e.Target+" "+e.Detail)
		}
	}
	if want := []string{"account.enable user:d.admin ", "account.disable user:d.admin Gerät verloren"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("Audit: %q", got)
	}
}
