package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Bereiche für Einstellungen und Ausnahmen.
const (
	ScopeGlobal = "global"
	ScopeGroup  = "group"
	ScopePC     = "pc"
)

// Setting ist ein gesetzter Wert in einem Bereich.
type Setting struct {
	Scope     string
	ScopeID   string
	Key       string
	Value     json.RawMessage
	UpdatedAt time.Time
	UpdatedBy string
}

// ExclusionRule ist eine Ausnahme oder Freigabe in einem Bereich.
type ExclusionRule struct {
	ID        int64
	Scope     string
	ScopeID   string
	Kind      string
	Target    string
	Action    string // exclude oder allow
	Reason    string
	Until     time.Time
	CreatedAt time.Time
	CreatedBy string
	Label     string // Titel des Updates, nur bei Art update und nur zur Anzeige
}

func validScope(scope, id string) error {
	switch {
	case scope == ScopeGlobal && id == "":
	case scope == ScopeGroup && id != "":
	case scope == ScopePC && id != "":
	default:
		return fmt.Errorf("Bereich %q/%q ungültig", scope, id)
	}
	return nil
}

// scopeTarget beschreibt den Bereich im Audit-Log.
func scopeTarget(scope, id string) string {
	if scope == ScopeGlobal {
		return "global"
	}
	return scope + ":" + id
}

// Settings liefert alle gesetzten Werte.
func (s *Store) Settings(ctx context.Context) ([]Setting, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT scope, scope_id, key, value, updated_at, updated_by FROM settings ORDER BY scope, scope_id, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Setting
	for rows.Next() {
		var st Setting
		var v string
		var at int64
		if err := rows.Scan(&st.Scope, &st.ScopeID, &st.Key, &v, &at, &st.UpdatedBy); err != nil {
			return nil, err
		}
		st.Value, st.UpdatedAt = json.RawMessage(v), time.UnixMilli(at).UTC()
		out = append(out, st)
	}
	return out, rows.Err()
}

// SetSettings setzt mehrere Werte eines Bereichs in einer Transaktion; ein
// Wert nil entfernt den Schlüssel (dann gilt der allgemeinere Bereich). Die
// Werte prüft der Aufrufer (internal/server/policy). Geändert wird nur, was
// sich unterscheidet; jede Änderung steht im Audit-Log. Liefert die Zahl der
// Änderungen.
func (s *Store) SetSettings(ctx context.Context, a Actor, scope, scopeID string, values map[string]json.RawMessage, now time.Time) (int, error) {
	if err := validScope(scope, scopeID); err != nil {
		return 0, err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := scopeExists(ctx, tx, scope, scopeID); err != nil {
		return 0, err
	}
	changed := 0
	for key, v := range values {
		var old string
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE scope = ? AND scope_id = ? AND key = ?`, scope, scopeID, key).Scan(&old)
		had := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		switch {
		case v == nil && !had, v != nil && had && old == string(v):
			continue
		case v == nil:
			if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE scope = ? AND scope_id = ? AND key = ?`, scope, scopeID, key); err != nil {
				return 0, err
			}
			if err := audit(ctx, tx, now, a, "setting.clear", scopeTarget(scope, scopeID), key); err != nil {
				return 0, err
			}
		default:
			if _, err := tx.ExecContext(ctx, `INSERT INTO settings(scope, scope_id, key, value, updated_at, updated_by) VALUES(?,?,?,?,?,?)
				ON CONFLICT(scope, scope_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
				scope, scopeID, key, string(v), ms(now), a.User); err != nil {
				return 0, err
			}
			if err := audit(ctx, tx, now, a, "setting.set", scopeTarget(scope, scopeID), key+"="+clipString(string(v), 400)); err != nil {
				return 0, err
			}
		}
		changed++
	}
	return changed, tx.Commit()
}

func scopeExists(ctx context.Context, tx *sql.Tx, scope, id string) error {
	var n int
	var err error
	switch scope {
	case ScopeGroup:
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM groups WHERE id = ?`, id).Scan(&n)
	case ScopePC:
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE id = ?`, id).Scan(&n)
	default:
		return nil
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ExclusionRules liefert alle Ausnahmen und Freigaben, auch abgelaufene.
func (s *Store) ExclusionRules(ctx context.Context) ([]ExclusionRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, scope, scope_id, kind, target, action, reason, until, created_at, created_by, label
		FROM exclusions ORDER BY kind, target COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExclusionRule
	for rows.Next() {
		var e ExclusionRule
		var until sql.NullInt64
		var created int64
		if err := rows.Scan(&e.ID, &e.Scope, &e.ScopeID, &e.Kind, &e.Target, &e.Action, &e.Reason, &until, &created, &e.CreatedBy, &e.Label); err != nil {
			return nil, err
		}
		e.Until, e.CreatedAt = fromMS(until), time.UnixMilli(created).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddExclusion legt eine Ausnahme oder Freigabe an. Die Form prüft der
// Aufrufer (protocol.ValidateExclusion über internal/server/policy).
func (s *Store) AddExclusion(ctx context.Context, a Actor, e ExclusionRule, now time.Time) (int64, error) {
	if err := validScope(e.Scope, e.ScopeID); err != nil {
		return 0, err
	}
	if e.Action != "exclude" && e.Action != "allow" {
		return 0, errors.New("Aktion ungültig")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := scopeExists(ctx, tx, e.Scope, e.ScopeID); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO exclusions(scope, scope_id, kind, target, action, reason, until, created_at, created_by, label)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, e.Scope, e.ScopeID, e.Kind, e.Target, e.Action, e.Reason, nullMS(e.Until), ms(now), a.User, e.Label)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if err := audit(ctx, tx, now, a, "exclusion.add", fmt.Sprintf("exclusion:%d", id), ruleText(e)); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// ruleText beschreibt eine Regel im Audit-Log.
func ruleText(e ExclusionRule) string {
	s := fmt.Sprintf("%s %s %s %s", e.Action, e.Kind, e.Target, scopeTarget(e.Scope, e.ScopeID))
	if !e.Until.IsZero() {
		s += " bis " + e.Until.UTC().Format("2006-01-02")
	}
	if e.Label != "" {
		s += " (" + e.Label + ")"
	}
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// UpdateExclusion ändert eine Ausnahme oder Freigabe. Angelegt-Zeitpunkt und
// -Konto bleiben; das Audit-Log hält alten und neuen Stand fest. Unveränderte
// Regeln schreiben keinen Eintrag. Die Form prüft der Aufrufer wie bei
// AddExclusion.
func (s *Store) UpdateExclusion(ctx context.Context, a Actor, id int64, e ExclusionRule, now time.Time) error {
	if err := validScope(e.Scope, e.ScopeID); err != nil {
		return err
	}
	if e.Action != "exclude" && e.Action != "allow" {
		return errors.New("Aktion ungültig")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old ExclusionRule
	var until sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT scope, scope_id, kind, target, action, reason, until, label FROM exclusions WHERE id = ?`, id).
		Scan(&old.Scope, &old.ScopeID, &old.Kind, &old.Target, &old.Action, &old.Reason, &until, &old.Label)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	old.Until = fromMS(until)
	if err := scopeExists(ctx, tx, e.Scope, e.ScopeID); err != nil {
		return err
	}
	before, after := ruleText(old), ruleText(e)
	if before == after {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exclusions SET scope = ?, scope_id = ?, kind = ?, target = ?, action = ?, reason = ?, until = ?, label = ? WHERE id = ?`,
		e.Scope, e.ScopeID, e.Kind, e.Target, e.Action, e.Reason, nullMS(e.Until), e.Label, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "exclusion.update", fmt.Sprintf("exclusion:%d", id), before+" → "+after); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteExclusion entfernt eine Ausnahme oder Freigabe.
func (s *Store) DeleteExclusion(ctx context.Context, a Actor, id int64, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind, target, action, scope, scopeID string
	err = tx.QueryRowContext(ctx, `SELECT kind, target, action, scope, scope_id FROM exclusions WHERE id = ?`, id).Scan(&kind, &target, &action, &scope, &scopeID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exclusions WHERE id = ?`, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "exclusion.delete", fmt.Sprintf("exclusion:%d", id),
		strings.Join([]string{action, kind, target, scopeTarget(scope, scopeID)}, " ")); err != nil {
		return err
	}
	return tx.Commit()
}

// deleteScope entfernt Einstellungen und Ausnahmen eines Bereichs, etwa
// beim Löschen einer Gruppe. Läuft in der Transaktion des Aufrufers.
func deleteScope(ctx context.Context, tx *sql.Tx, scope, id string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE scope = ? AND scope_id = ?`, scope, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM exclusions WHERE scope = ? AND scope_id = ?`, scope, id)
	return err
}
