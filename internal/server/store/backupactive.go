package store

import (
	"context"
	"database/sql"
	"time"
)

// BackupActivity ist, was „Sicherung überfällig“ für einen PC braucht (I15,
// I17).
type BackupActivity struct {
	Since        time.Time // Sicherung aktiv seit; Null, solange die Wartung ihn nicht eingetragen hat
	LastDone     time.Time // Ende des letzten Laufs mit Stand
	LastProgress time.Time // Ende (bei laufenden: Beginn) des letzten Laufs mit hochgeladenen Bytes
}

// SetBackupActive gleicht backup_active an die PCs mit aktiver Sicherung an:
// Neue bekommen now, PCs ohne aktive Sicherung fallen heraus.
func (s *Store) SetBackupActive(ctx context.Context, ids []string, now time.Time) error {
	keep := map[string]bool{}
	for _, id := range ids {
		keep[id] = true
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT agent_id FROM backup_active`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		have[id] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for id := range have {
		if !keep[id] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM backup_active WHERE agent_id = ?`, id); err != nil {
				return err
			}
		}
	}
	for id := range keep {
		if !have[id] {
			if _, err := tx.ExecContext(ctx, `INSERT INTO backup_active(agent_id, since) VALUES(?, ?)`, id, ms(now)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// BackupActivities liefert je PC mit Eintrag in backup_active oder mit
// Läufen den Stand für „Sicherung überfällig“.
func (s *Store) BackupActivities(ctx context.Context) (map[string]BackupActivity, error) {
	out := map[string]BackupActivity{}
	rows, err := s.r.QueryContext(ctx, `SELECT agent_id, since FROM backup_active`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var since int64
		if err := rows.Scan(&id, &since); err != nil {
			rows.Close()
			return nil, err
		}
		out[id] = BackupActivity{Since: time.UnixMilli(since).UTC()}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	rows, err = s.r.QueryContext(ctx, `SELECT agent_id,
		MAX(CASE WHEN status = ? THEN ended_at END),
		MAX(CASE WHEN uploaded > 0 THEN COALESCE(ended_at, started_at) END)
		FROM backup_runs GROUP BY agent_id`, BackupDone)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var done, progress sql.NullInt64
		if err := rows.Scan(&id, &done, &progress); err != nil {
			return nil, err
		}
		a := out[id]
		a.LastDone, a.LastProgress = fromMS(done), fromMS(progress)
		out[id] = a
	}
	return out, rows.Err()
}
