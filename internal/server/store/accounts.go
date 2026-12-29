package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
)

// Sitzungsdauer: Ablauf nach Inaktivität und spätestens nach SessionMax.
const (
	SessionIdle = 30 * time.Minute
	SessionMax  = 12 * time.Hour
	// sessionTouch: last_seen wird höchstens so oft geschrieben, damit nicht
	// jede Anfrage in die Datenbank schreibt.
	sessionTouch = time.Minute
	// throttleForget: Nach so langer Ruhe beginnt die Zählung neu.
	throttleForget = 24 * time.Hour
	// DefaultSetupTTL ist die Laufzeit eines Einrichtungslinks.
	DefaultSetupTTL = 24 * time.Hour
)

// Fehler der Anmeldung.
var (
	ErrSetupLinkInvalid = errors.New("Einrichtungslink ungültig, abgelaufen oder schon benutzt")
	ErrNameTaken        = errors.New("Kontoname schon vergeben")
	ErrCodeUsed         = errors.New("Code schon verwendet")
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// NormalizeUserName macht aus der Eingabe einen Kontonamen oder meldet einen
// Fehler. Namen sind klein geschrieben.
func NormalizeUserName(s string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(s))
	if !namePattern.MatchString(n) {
		return "", errors.New("Kontoname: 2 bis 64 Zeichen, nur a–z, 0–9, Punkt, Bindestrich und Unterstrich, am Anfang ein Buchstabe oder eine Ziffer")
	}
	return n, nil
}

// TOTPAAD bindet das verschlüsselte TOTP-Geheimnis an das Konto.
func TOTPAAD(name string) []byte { return []byte("totp:" + name) }

// CountUsers zählt die Konten.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// CreateSetupLink legt einen einmaligen Einrichtungslink an und liefert das
// Token im Klartext.
func (s *Store) CreateSetupLink(ctx context.Context, a Actor, ttl time.Duration, now time.Time) (string, time.Time, error) {
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return "", time.Time{}, errors.New("Laufzeit muss zwischen 1 Sekunde und 7 Tagen liegen")
	}
	tok := auth.NewToken()
	exp := now.Add(ttl)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO setup_links(token_hash, created_at, created_by, expires_at) VALUES(?,?,?,?)`,
		auth.HashToken(tok), ms(now), a.User, ms(exp))
	if err != nil {
		return "", time.Time{}, err
	}
	id, _ := res.LastInsertId()
	if err := audit(ctx, tx, now, a, "account.link", fmt.Sprintf("link:%d", id), "gültig bis "+exp.UTC().Format(time.RFC3339)); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, tx.Commit()
}

// CheckSetupLink prüft, ob der Link noch nutzbar ist.
func (s *Store) CheckSetupLink(ctx context.Context, token string, now time.Time) error {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM setup_links WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		auth.HashToken(token), ms(now)).Scan(&n)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrSetupLinkInvalid
	}
	return nil
}

// NewUser beschreibt ein neues Konto. Passwort und Geheimnis sind schon
// gehasht bzw. verschlüsselt.
type NewUser struct {
	Name           string
	PasswordHash   string
	SealedSecret   []byte
	TOTPStep       int64 // der bei der Einrichtung bestätigte Schritt
	RecoveryHashes [][]byte
}

// CreateUser verbraucht den Einrichtungslink und legt das Konto an, alles in
// einer Transaktion.
func (s *Store) CreateUser(ctx context.Context, token string, u NewUser, ip string, now time.Time) (int64, error) {
	if _, err := NormalizeUserName(u.Name); err != nil || u.Name != strings.ToLower(u.Name) {
		return 0, errors.New("Kontoname ungültig")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var linkID int64
	var creator string
	err = tx.QueryRowContext(ctx, `SELECT id, created_by FROM setup_links WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		auth.HashToken(token), ms(now)).Scan(&linkID, &creator)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrSetupLinkInvalid
	}
	if err != nil {
		return 0, err
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE name = ?`, u.Name).Scan(&exists); err != nil {
		return 0, err
	}
	if exists > 0 {
		return 0, ErrNameTaken
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users(name, password_hash, totp_secret, totp_last_step, created_at, created_by)
		VALUES(?,?,?,?,?,?)`, u.Name, u.PasswordHash, u.SealedSecret, u.TOTPStep, ms(now), creator)
	if err != nil {
		return 0, err
	}
	uid, _ := res.LastInsertId()
	for _, h := range u.RecoveryHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes(user_id, code_hash) VALUES(?,?)`, uid, h); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE setup_links SET used_at = ?, user_id = ? WHERE id = ?`, ms(now), uid, linkID); err != nil {
		return 0, err
	}
	if err := audit(ctx, tx, now, Actor{User: u.Name, IP: ip}, "account.create", "user:"+u.Name,
		fmt.Sprintf("über link:%d von %s, %d Wiederherstellungscodes", linkID, creator, len(u.RecoveryHashes))); err != nil {
		return 0, err
	}
	return uid, tx.Commit()
}

// LoginUser ist, was die Anmeldung über ein Konto wissen muss.
type LoginUser struct {
	ID           int64
	Name         string
	PasswordHash string
	SealedSecret []byte
	LastStep     int64
	Disabled     bool
}

// UserForLogin liefert das Konto zum Namen oder ErrNotFound.
func (s *Store) UserForLogin(ctx context.Context, name string) (LoginUser, error) {
	var u LoginUser
	var disabled sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT id, name, password_hash, totp_secret, totp_last_step, disabled_at FROM users WHERE name = ?`,
		name).Scan(&u.ID, &u.Name, &u.PasswordHash, &u.SealedSecret, &u.LastStep, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	u.Disabled = disabled.Valid
	return u, err
}

// ThrottleKeys liefert die Schlüssel der Fehlversuchszählung.
func ThrottleKeys(name, ip string) (nameKey, ipKey string) { return "name:" + name, "ip:" + ip }

// LockedUntil liefert das spätere Sperrende der Schlüssel oder die Nullzeit.
func (s *Store) LockedUntil(ctx context.Context, now time.Time, keys ...string) (time.Time, error) {
	var until time.Time
	for _, k := range keys {
		var v sql.NullInt64
		err := s.r.QueryRowContext(ctx, `SELECT locked_until FROM login_throttle WHERE key = ?`, k).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return time.Time{}, err
		}
		if t := fromMS(v); t.After(now) && t.After(until) {
			until = t
		}
	}
	return until, nil
}

// LoginFailure zählt einen Fehlversuch für Name und IP, setzt die Sperre und
// schreibt das Audit-Log. reason geht nur ins Log, nie an den Nutzer.
func (s *Store) LoginFailure(ctx context.Context, name, ip, reason string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	nameKey, ipKey := ThrottleKeys(name, ip)
	for _, k := range []struct {
		key  string
		free int
	}{{nameKey, auth.FreeFailures}, {ipKey, auth.FreeFailuresIP}} {
		var failures int
		var updated int64
		err := tx.QueryRowContext(ctx, `SELECT failures, updated_at FROM login_throttle WHERE key = ?`, k.key).Scan(&failures, &updated)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			failures = 0
		case err != nil:
			return err
		case now.Sub(time.UnixMilli(updated)) > throttleForget:
			failures = 0
		}
		failures++
		var locked sql.NullInt64
		if d := auth.LockoutAfter(failures, k.free); d > 0 {
			locked = nullMS(now.Add(d))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO login_throttle(key, failures, locked_until, updated_at) VALUES(?,?,?,?)
			ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
			k.key, failures, locked, ms(now)); err != nil {
			return err
		}
	}
	if err := audit(ctx, tx, now, Actor{User: name, IP: ip}, "login.failure", "user:"+name, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// LoginBlocked schreibt einen abgewiesenen Versuch während einer Sperre ins
// Audit-Log, ohne die Sperre zu verlängern.
func (s *Store) LoginBlocked(ctx context.Context, name, ip string, until, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := audit(ctx, tx, now, Actor{User: name, IP: ip}, "login.blocked", "user:"+name, "gesperrt bis "+until.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	return tx.Commit()
}

// SecondFactor ist der bestätigte zweite Faktor einer Anmeldung: entweder
// ein TOTP-Schritt oder der Hash eines Wiederherstellungscodes.
type SecondFactor struct {
	TOTPStep     int64
	RecoveryHash []byte
}

// RecoveryCodeValid meldet, ob der Code zum Konto gehört und unbenutzt ist.
func (s *Store) RecoveryCodeValid(ctx context.Context, userID int64, hash []byte) (bool, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		userID, hash).Scan(&n)
	return n == 1, err
}

// Session ist eine angemeldete Sitzung.
type Session struct {
	UserID   int64
	UserName string
	CSRF     string
	Created  time.Time
	// Expires ist der Zeitpunkt, zu dem die Sitzung ohne weitere Aktivität
	// endet: 30 Minuten nach der letzten Aktivität, höchstens 12 Stunden nach
	// der Anmeldung. Nur von SessionByToken und PeekSession gesetzt.
	Expires time.Time
}

// LoginSuccess verbraucht den zweiten Faktor, setzt die Zähler zurück, legt
// die Sitzung an und schreibt das Audit-Log. Liefert das Sitzungstoken.
// Wurde der Faktor inzwischen verbraucht (gleichzeitige Anmeldung mit
// demselben Code), kommt ErrCodeUsed.
func (s *Store) LoginSuccess(ctx context.Context, u LoginUser, f SecondFactor, ip, userAgent string, now time.Time) (string, Session, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()
	detail := "TOTP"
	if f.RecoveryHash != nil {
		res, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
			ms(now), u.ID, f.RecoveryHash)
		if err != nil {
			return "", Session{}, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return "", Session{}, ErrCodeUsed
		}
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, u.ID).Scan(&left); err != nil {
			return "", Session{}, err
		}
		detail = fmt.Sprintf("Wiederherstellungscode, noch %d übrig", left)
	} else {
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, f.TOTPStep, u.ID, f.TOTPStep)
		if err != nil {
			return "", Session{}, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return "", Session{}, ErrCodeUsed
		}
	}
	nameKey, ipKey := ThrottleKeys(u.Name, ip)
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE key IN (?, ?)`, nameKey, ipKey); err != nil {
		return "", Session{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login = ? WHERE id = ?`, ms(now), u.ID); err != nil {
		return "", Session{}, err
	}
	tok := auth.NewToken()
	sess := Session{UserID: u.ID, UserName: u.Name, CSRF: auth.NewToken(), Created: now}
	if len(userAgent) > 300 {
		userAgent = userAgent[:300]
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(token_hash, user_id, csrf, created_at, last_seen, ip, user_agent) VALUES(?,?,?,?,?,?,?)`,
		auth.HashToken(tok), u.ID, sess.CSRF, ms(now), ms(now), ip, userAgent); err != nil {
		return "", Session{}, err
	}
	if err := audit(ctx, tx, now, Actor{User: u.Name, IP: ip}, "login.success", "user:"+u.Name, detail); err != nil {
		return "", Session{}, err
	}
	return tok, sess, tx.Commit()
}

// SessionByToken liefert die Sitzung zum Token. Abgelaufene Sitzungen werden
// gelöscht und als ErrNotFound gemeldet. Der Aufruf zählt als Aktivität.
func (s *Store) SessionByToken(ctx context.Context, token string, now time.Time) (Session, error) {
	return s.session(ctx, token, now, true)
}

// PeekSession prüft die Sitzung wie SessionByToken, zählt aber nicht als
// Aktivität. Für Anfragen, die eine offene Seite von selbst stellt
// (Live-Ansicht, Aktualisieren im Hintergrund): Sie dürfen eine Sitzung nicht
// über den Ablauf nach Inaktivität hinaus am Leben halten.
func (s *Store) PeekSession(ctx context.Context, token string, now time.Time) (Session, error) {
	return s.session(ctx, token, now, false)
}

func (s *Store) session(ctx context.Context, token string, now time.Time, touch bool) (Session, error) {
	h := auth.HashToken(token)
	var sess Session
	var created, seen int64
	var disabled sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT s.user_id, u.name, s.csrf, s.created_at, s.last_seen, u.disabled_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`, h).
		Scan(&sess.UserID, &sess.UserName, &sess.CSRF, &created, &seen, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return sess, ErrNotFound
	}
	if err != nil {
		return sess, err
	}
	sess.Created = time.UnixMilli(created).UTC()
	lastSeen := time.UnixMilli(seen)
	if disabled.Valid || now.Sub(lastSeen) > SessionIdle || now.Sub(sess.Created) > SessionMax || now.Before(sess.Created.Add(-time.Minute)) {
		s.w.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, h)
		return Session{}, ErrNotFound
	}
	if touch && now.Sub(lastSeen) > sessionTouch {
		if _, err := s.w.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE token_hash = ?`, ms(now), h); err != nil {
			return sess, err
		}
		lastSeen = now
	}
	sess.Expires = lastSeen.Add(SessionIdle).UTC()
	if limit := sess.Created.Add(SessionMax); limit.Before(sess.Expires) {
		sess.Expires = limit
	}
	return sess, nil
}

// Logout beendet die Sitzung.
func (s *Store) Logout(ctx context.Context, token string, a Actor, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, auth.HashToken(token))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if err := audit(ctx, tx, now, a, "logout", "user:"+a.User, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// UserInfo ist ein Konto in der Übersicht.
type UserInfo struct {
	Name      string
	CreatedAt time.Time
	CreatedBy string
	LastLogin time.Time
	Disabled  time.Time // Nullzeit: aktiv
	Sessions  int
}

// ListUsers liefert alle Konten nach Name.
func (s *Store) ListUsers(ctx context.Context) ([]UserInfo, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT u.name, u.created_at, u.created_by, u.last_login, u.disabled_at,
		(SELECT count(*) FROM sessions s WHERE s.user_id = u.id) FROM users u ORDER BY u.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserInfo
	for rows.Next() {
		var u UserInfo
		var created int64
		var last, disabled sql.NullInt64
		if err := rows.Scan(&u.Name, &created, &u.CreatedBy, &last, &disabled, &u.Sessions); err != nil {
			return nil, err
		}
		u.CreatedAt, u.LastLogin, u.Disabled = time.UnixMilli(created).UTC(), fromMS(last), fromMS(disabled)
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserDisabled sperrt ein Konto oder gibt es wieder frei. Beim Sperren
// enden alle Sitzungen des Kontos sofort. Ein Konto, das schon im
// gewünschten Zustand ist, bleibt unverändert und ohne Eintrag im Audit-Log.
func (s *Store) SetUserDisabled(ctx context.Context, a Actor, name string, disabled bool, reason string, now time.Time) error {
	if len(reason) > 200 {
		return errors.New("Grund zu lang")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	var cur sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT id, disabled_at FROM users WHERE name = ?`, name).Scan(&id, &cur)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if cur.Valid == disabled {
		return nil
	}
	action := "account.enable"
	var val sql.NullInt64
	if disabled {
		action, val = "account.disable", nullMS(now)
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled_at = ? WHERE id = ?`, val, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, action, "user:"+name, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeExpired löscht abgelaufene Sitzungen, Einrichtungslinks und alte
// Fehlversuchszähler.
func (s *Store) PurgeExpired(ctx context.Context, now time.Time) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`,
		ms(now.Add(-SessionIdle)), ms(now.Add(-SessionMax)))
	if err != nil {
		return err
	}
	if _, err := s.w.ExecContext(ctx, `DELETE FROM login_throttle WHERE updated_at < ? AND (locked_until IS NULL OR locked_until < ?)`,
		ms(now.Add(-throttleForget)), ms(now)); err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `DELETE FROM setup_links WHERE used_at IS NULL AND expires_at < ?`, ms(now.Add(-7*24*time.Hour)))
	return err
}
