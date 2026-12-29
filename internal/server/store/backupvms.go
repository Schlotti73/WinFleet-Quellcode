package store

import (
	"context"
	"database/sql"
)

// DoneBackupRun verbindet einen abgeschlossenen Lauf mit seinem Stand.
type DoneBackupRun struct {
	ID, AgentID, Snapshot string
}

// DoneBackupRuns liefert die abgeschlossenen Läufe eines PCs, ohne agentID
// die aller PCs, neueste zuerst.
func (s *Store) DoneBackupRuns(ctx context.Context, agentID string) ([]DoneBackupRun, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, agent_id, snapshot FROM backup_runs
		WHERE status = ? AND snapshot <> '' AND (? = '' OR agent_id = ?) ORDER BY ended_at DESC, id`, BackupDone, agentID, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DoneBackupRun
	for rows.Next() {
		var r DoneBackupRun
		if err := rows.Scan(&r.ID, &r.AgentID, &r.Snapshot); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// BackupRunHyperV liefert den Teil über VMs aus dem Bericht eines Laufs als
// JSON; nil, wenn der Lauf keine VMs gesichert hat.
func (s *Store) BackupRunHyperV(ctx context.Context, id string) ([]byte, error) {
	var raw sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT CASE WHEN json_valid(report) THEN json_extract(report, '$.hyperv') END
		FROM backup_runs WHERE id = ?`, id).Scan(&raw)
	if err != nil || !raw.Valid {
		return nil, err
	}
	return []byte(raw.String), nil
}
