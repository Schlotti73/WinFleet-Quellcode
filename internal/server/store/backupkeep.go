package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// KeptSnapshot ist ein dauerhaft behaltener Stand (S10).
type KeptSnapshot struct {
	Snapshot string
	AgentID  string
	Created  time.Time
	KeptAt   time.Time
	KeptBy   string
	Note     string
}

// MaxKeepNote begrenzt den Grund, warum ein Stand bleibt.
const MaxKeepNote = 200

// ErrNotKept meldet, dass ein Stand nicht dauerhaft behalten wird.
var ErrNotKept = errors.New("Stand wird nicht dauerhaft behalten")

// KeepSnapshot behält den Stand eines abgeschlossenen Laufs des PCs
// dauerhaft. Einen Stand, den kein Lauf des PCs ergeben hat, lehnt es mit
// ErrNotFound ab; ein schon behaltener bleibt unverändert (false).
func (s *Store) KeepSnapshot(ctx context.Context, a Actor, agentID, snapshot, note string, now time.Time) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var ended sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT ended_at FROM backup_runs WHERE agent_id = ? AND snapshot = ? AND status = ?`,
		agentID, snapshot, BackupDone).Scan(&ended)
	if errors.Is(err, sql.ErrNoRows) || snapshot == "" {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO backup_keep(snapshot, agent_id, created, kept_at, kept_by, note) VALUES(?,?,?,?,?,?)
		ON CONFLICT(snapshot) DO NOTHING`, snapshot, agentID, ended.Int64, ms(now), a.User, note)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	detail := "Stand " + snapshot + " dauerhaft behalten"
	if note != "" {
		detail += ": " + note
	}
	if err := audit(ctx, tx, now, a, "backup.keep", agentID, detail); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// UnkeepSnapshot gibt einen dauerhaft behaltenen Stand des PCs frei; danach
// gilt für ihn wieder die Aufbewahrung.
func (s *Store) UnkeepSnapshot(ctx context.Context, a Actor, agentID, snapshot string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM backup_keep WHERE snapshot = ? AND agent_id = ?`, snapshot, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotKept
	}
	if err := audit(ctx, tx, now, a, "backup.unkeep", agentID, "Stand "+snapshot+" nicht mehr dauerhaft behalten"); err != nil {
		return err
	}
	return tx.Commit()
}

// KeptSnapshots liefert die dauerhaft behaltenen Stände, neueste zuerst;
// mit agentID nur die dieses PCs.
func (s *Store) KeptSnapshots(ctx context.Context, agentID string) ([]KeptSnapshot, error) {
	q := `SELECT snapshot, agent_id, created, kept_at, kept_by, note FROM backup_keep`
	var args []any
	if agentID != "" {
		q += ` WHERE agent_id = ?`
		args = append(args, agentID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY created DESC, snapshot`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeptSnapshot
	for rows.Next() {
		var k KeptSnapshot
		var created, kept int64
		if err := rows.Scan(&k.Snapshot, &k.AgentID, &created, &kept, &k.KeptBy, &k.Note); err != nil {
			return nil, err
		}
		k.Created, k.KeptAt = time.UnixMilli(created).UTC(), time.UnixMilli(kept).UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

// AddRemovedPath merkt sich einen aus allen Ständen des PCs entfernten Pfad
// (I20). Das Audit-Log schreibt der Aufrufer mit der Aktion selbst.
func (s *Store) AddRemovedPath(ctx context.Context, a Actor, agentID, path string, now time.Time) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO backup_removed_paths(agent_id, path, removed_at, removed_by) VALUES(?,?,?,?)
		ON CONFLICT(agent_id, path) DO NOTHING`, agentID, path, ms(now), a.User)
	return err
}

// RemovedPaths liefert die entfernten Pfade eines PCs in der Reihenfolge
// des Entfernens.
func (s *Store) RemovedPaths(ctx context.Context, agentID string) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT path FROM backup_removed_paths WHERE agent_id = ? ORDER BY removed_at, path`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
