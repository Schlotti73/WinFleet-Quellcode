// Package store ist die SQLite-Datenbank des Servers.
//
// Es gibt genau eine schreibende Verbindung; gelesen wird über einen eigenen
// Pool. Migrationen laufen beim Start, vorher entsteht eine Sicherungskopie per
// VACUUM INTO.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store kapselt die Datenbank.
type Store struct {
	w    *sql.DB // genau eine Verbindung, alle Schreibzugriffe
	r    *sql.DB // lesende Verbindungen
	path string
}

// Fehler, die Aufrufer unterscheiden müssen.
var (
	ErrNotFound      = errors.New("nicht gefunden")
	ErrTokenInvalid  = errors.New("Beitritts-Token ungültig, abgelaufen oder verbraucht")
	ErrRevoked       = errors.New("Zertifikat oder Agent gesperrt")
	ErrUnknownCert   = errors.New("Zertifikat unbekannt")
	ErrNotRevoked    = errors.New("PC ist nicht gesperrt; erst sperren, dann löschen")
	ErrAgentInactive = errors.New("Agent nicht aktiv")
)

func dsn(path string) string {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	return "file:" + filepath.ToSlash(path) + "?" + q.Encode()
}

// Open öffnet die Datenbank und führt ausstehende Migrationen aus.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	w, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetConnMaxIdleTime(0)
	s := &Store{w: w, path: path}
	if err := s.migrate(ctx); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	s.r = r
	return s, nil
}

// Close schließt alle Verbindungen.
func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// ForeignVersion ändert sich, sobald ein anderer Prozess geschrieben hat,
// etwa ein Befehl der Konsole oder das Menü. Eigene Änderungen zählen nicht,
// weil die Abfrage über die einzige schreibende Verbindung läuft.
func (s *Store) ForeignVersion(ctx context.Context) (v int64, err error) {
	err = s.w.QueryRowContext(ctx, "PRAGMA data_version").Scan(&v)
	return v, err
}

// Backup schreibt eine konsistente Kopie nach dst (VACUUM INTO). dst darf
// noch nicht existieren.
func (s *Store) Backup(ctx context.Context, dst string) error {
	_, err := s.w.ExecContext(ctx, "VACUUM INTO ?", dst)
	return err
}

type migration struct {
	version int
	name    string
	sql     string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return nil, fmt.Errorf("Migration %s: Name muss mit Nummer_ beginnen", e.Name())
		}
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{v, e.Name(), string(b)})
	}
	slices.SortFunc(out, func(a, b migration) int { return a.version - b.version })
	for i, m := range out {
		if m.version != i+1 {
			return nil, fmt.Errorf("Migrationen lückenhaft bei %s", m.name)
		}
	}
	return out, nil
}

func (s *Store) migrate(ctx context.Context) error {
	ms, err := loadMigrations()
	if err != nil {
		return err
	}
	var current int
	if err := s.w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current > len(ms) {
		return fmt.Errorf("Datenbank hat Version %d, dieser Server kennt nur %d: älteren Server nicht auf neuer Datenbank starten", current, len(ms))
	}
	if current == len(ms) {
		return nil
	}
	if current > 0 {
		backup := fmt.Sprintf("%s.v%d-%s.bak", s.path, current, time.Now().UTC().Format("20060102T150405Z"))
		if err := s.Backup(ctx, backup); err != nil {
			return fmt.Errorf("Sicherung vor Migration: %w", err)
		}
	}
	for _, m := range ms[current:] {
		tx, err := s.w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("Migration %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Zeitstempel liegen als Unix-Millisekunden in der Datenbank.
func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.UnixMilli(v.Int64).UTC()
}

func nullMS(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

// Actor beschreibt, wer eine Aktion auslöst (für das Audit-Log).
type Actor struct {
	User string // Kontoname, "cli" oder "agent:<id>"
	IP   string
}

func audit(ctx context.Context, tx *sql.Tx, now time.Time, a Actor, action, target, detail string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log(at, actor, ip, action, target, detail) VALUES(?,?,?,?,?,?)`,
		ms(now), a.User, a.IP, action, target, detail)
	return err
}

// Record schreibt einen Eintrag ins Audit-Log für eine Aktion, die nicht in
// der Datenbank stattfindet, etwa eine Sicherung.
func (s *Store) Record(ctx context.Context, a Actor, action, target, detail string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := audit(ctx, tx, now, a, action, target, detail); err != nil {
		return err
	}
	return tx.Commit()
}

// AuditEntry ist ein Eintrag im Audit-Log.
type AuditEntry struct {
	At     time.Time
	Actor  string
	IP     string
	Action string
	Target string
	Detail string
}

// Audit liefert die letzten Einträge, neueste zuerst.
func (s *Store) Audit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT at, actor, ip, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at sql.NullInt64
		if err := rows.Scan(&at, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		e.At = fromMS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastAudit liefert den Zeitpunkt des letzten Eintrags einer Aktion, null
// wenn es keinen gibt.
func (s *Store) LastAudit(ctx context.Context, action string) (time.Time, error) {
	var at sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT MAX(at) FROM audit_log WHERE action = ?`, action).Scan(&at)
	return fromMS(at), err
}

// AuditFor liefert die letzten Einträge zu bestimmten Aktionen, neueste
// zuerst.
func (s *Store) AuditFor(ctx context.Context, actions []string, limit int) ([]AuditEntry, error) {
	if len(actions) == 0 {
		return nil, nil
	}
	q := `SELECT at, actor, ip, action, target, detail FROM audit_log WHERE action IN (?` +
		strings.Repeat(",?", len(actions)-1) + `) ORDER BY at DESC, id DESC LIMIT ?`
	args := make([]any, 0, len(actions)+1)
	for _, a := range actions {
		args = append(args, a)
	}
	rows, err := s.r.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at sql.NullInt64
		if err := rows.Scan(&at, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		e.At = fromMS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// BumpVersionForTest erhöht die Version des Schemas um eins, ohne etwas zu
// ändern. Nur für den absichtlich defekten Server der VM-Probe (H3): So
// sieht der Rücksprung eine Datenbank, die ein älterer Server nicht öffnet.
func (s *Store) BumpVersionForTest(ctx context.Context) (int, error) {
	var v int
	if err := s.w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return 0, err
	}
	_, err := s.w.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v+1))
	return v + 1, err
}

// FileVersion liest die Version des Schemas (user_version) einer
// Datenbankdatei, ohne sie zu migrieren. Der Rücksprung nach einem Update
// erkennt daran, ob die Datenbank zurück muss (E30).
func FileVersion(ctx context.Context, path string) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var v int
	err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
	return v, err
}
