package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Zustände eines Sicherungslaufs.
const (
	BackupRunning = "running"
	BackupDone    = "done"
	BackupAborted = "aborted"
	BackupFailed  = "failed"
	BackupHalted  = "halted" // Höchstmenge je Lauf erreicht (I23)
)

// BackupRun ist ein Sicherungslauf eines PCs (S7).
type BackupRun struct {
	ID             string
	AgentID        string
	Trigger        string
	CommandID      string
	PolicyVersion  string
	Status         string
	Reason         string
	Detail         string
	StartedAt      time.Time
	EndedAt        time.Time
	LimitBytes     int64
	Uploaded       int64
	Stored         int64
	Chunks         int64
	Snapshot       string
	ManifestSHA256 string
	Files          int64
	Size           int64
	// Freigabe eines angehaltenen Laufs (I23).
	ReleasedAt time.Time
	ReleasedBy string
}

const backupRunCols = `id, agent_id, trigger, command_id, policy_version, status, reason, detail, started_at, ended_at,
	limit_bytes, uploaded, stored, chunks, snapshot, manifest_sha256, files, size, released_at, released_by`

func scanBackupRun(sc interface{ Scan(...any) error }) (BackupRun, error) {
	var r BackupRun
	var started int64
	var ended, released sql.NullInt64
	err := sc.Scan(&r.ID, &r.AgentID, &r.Trigger, &r.CommandID, &r.PolicyVersion, &r.Status, &r.Reason, &r.Detail, &started, &ended,
		&r.LimitBytes, &r.Uploaded, &r.Stored, &r.Chunks, &r.Snapshot, &r.ManifestSHA256, &r.Files, &r.Size, &released, &r.ReleasedBy)
	r.StartedAt, r.EndedAt, r.ReleasedAt = time.UnixMilli(started).UTC(), fromMS(ended), fromMS(released)
	return r, err
}

// StartBackupRun legt einen Lauf an. Ein noch laufender Lauf desselben PCs
// endet dabei als abgebrochen („neuer Lauf begonnen“), etwa nach einem
// Neustart des Agents.
func (s *Store) StartBackupRun(ctx context.Context, r BackupRun) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE backup_runs SET status = ?, reason = 'superseded', detail = 'neuer Lauf begonnen', ended_at = ?
		WHERE agent_id = ? AND status = ?`, BackupAborted, ms(r.StartedAt), r.AgentID, BackupRunning); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO backup_runs(id, agent_id, trigger, command_id, policy_version, status, started_at, limit_bytes)
		VALUES(?,?,?,?,?,?,?,?)`, r.ID, r.AgentID, r.Trigger, r.CommandID, r.PolicyVersion, BackupRunning, ms(r.StartedAt), r.LimitBytes); err != nil {
		return err
	}
	return tx.Commit()
}

// AddBackupUpload zählt einen hochgeladenen Pack zum Lauf.
func (s *Store) AddBackupUpload(ctx context.Context, id string, chunks, uploaded, stored int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE backup_runs SET chunks = chunks + ?, uploaded = uploaded + ?, stored = stored + ?
		WHERE id = ? AND status = ?`, chunks, uploaded, stored, id, BackupRunning)
	return err
}

// FinishBackupRun schließt einen Lauf mit Stand ab.
func (s *Store) FinishBackupRun(ctx context.Context, id, snapshot, manifestSHA string, files, size int64, now time.Time) error {
	return s.endBackupRun(ctx, `UPDATE backup_runs SET status = ?, snapshot = ?, manifest_sha256 = ?, files = ?, size = ?, ended_at = ?
		WHERE id = ? AND status = ?`, BackupDone, snapshot, manifestSHA, files, size, ms(now), id, BackupRunning)
}

// SetBackupReport legt den Bericht des Agents zum Lauf (JSON von
// protocol.BackupReport, schon geprüft).
func (s *Store) SetBackupReport(ctx context.Context, id string, report []byte) error {
	res, err := s.w.ExecContext(ctx, `UPDATE backup_runs SET report = ? WHERE id = ?`, string(report), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// BackupRunReport liefert den Bericht eines Laufs, leer ohne Bericht.
func (s *Store) BackupRunReport(ctx context.Context, id string) ([]byte, error) {
	var rep string
	err := s.r.QueryRowContext(ctx, `SELECT report FROM backup_runs WHERE id = ?`, id).Scan(&rep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return []byte(rep), err
}

// EndBackupRun beendet einen Lauf ohne Stand.
func (s *Store) EndBackupRun(ctx context.Context, id, status, reason, detail string, now time.Time) error {
	if !slices.Contains([]string{BackupAborted, BackupFailed, BackupHalted}, status) {
		return errors.New("Zustand ungültig")
	}
	return s.endBackupRun(ctx, `UPDATE backup_runs SET status = ?, reason = ?, detail = ?, ended_at = ? WHERE id = ? AND status = ?`,
		status, reason, clipString(detail, 500), ms(now), id, BackupRunning)
}

func (s *Store) endBackupRun(ctx context.Context, q string, args ...any) error {
	res, err := s.w.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AbortRunningBackups beendet alle noch laufenden Läufe, etwa beim Start
// des Servers: Die offenen Packs gingen mit dem alten Prozess verloren.
func (s *Store) AbortRunningBackups(ctx context.Context, reason, detail string, now time.Time) (int64, error) {
	res, err := s.w.ExecContext(ctx, `UPDATE backup_runs SET status = ?, reason = ?, detail = ?, ended_at = ? WHERE status = ?`,
		BackupAborted, reason, detail, ms(now), BackupRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetBackupRun liefert einen Lauf.
func (s *Store) GetBackupRun(ctx context.Context, id string) (BackupRun, error) {
	r, err := scanBackupRun(s.r.QueryRowContext(ctx, `SELECT `+backupRunCols+` FROM backup_runs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRun{}, ErrNotFound
	}
	return r, err
}

// BackupRuns liefert die letzten Läufe eines PCs, neueste zuerst.
func (s *Store) BackupRuns(ctx context.Context, agentID string, limit int) ([]BackupRun, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+backupRunCols+` FROM backup_runs WHERE agent_id = ? ORDER BY started_at DESC, id LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupRun
	for rows.Next() {
		r, err := scanBackupRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastBackupDone liefert den letzten abgeschlossenen Lauf eines PCs.
func (s *Store) LastBackupDone(ctx context.Context, agentID string) (BackupRun, error) {
	r, err := scanBackupRun(s.r.QueryRowContext(ctx, `SELECT `+backupRunCols+` FROM backup_runs
		WHERE agent_id = ? AND status = ? ORDER BY ended_at DESC LIMIT 1`, agentID, BackupDone))
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRun{}, ErrNotFound
	}
	return r, err
}

// BackupUploadHistory liefert die hochgeladenen Bytes der letzten bis zu n
// abgeschlossenen Läufe eines PCs (I23), neueste zuerst. Läufe ohne Stand
// zählen nicht: Sie sind kein „üblicher“ Zuwachs.
func (s *Store) BackupUploadHistory(ctx context.Context, agentID string, n int) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT uploaded FROM backup_runs WHERE agent_id = ? AND status = ?
		ORDER BY ended_at DESC LIMIT ?`, agentID, BackupDone, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// BackupUploadedTotal ist die Summe der hochgeladenen Bytes aller Läufe
// eines PCs, für die erste Sicherung über mehrere Fenster (I17).
func (s *Store) BackupUploadedTotal(ctx context.Context, agentID string) (int64, error) {
	var n int64
	err := s.r.QueryRowContext(ctx, `SELECT COALESCE(SUM(uploaded), 0) FROM backup_runs WHERE agent_id = ?`, agentID).Scan(&n)
	return n, err
}

// BackupFigures sind Zahlen aus dem Bericht eines Laufs für Tabellen.
type BackupFigures struct {
	Seconds int64 // Dauer ab dem Snapshot
	Read    int64 // gelesene Bytes
}

// BackupRunFigures liefert je Lauf eines PCs mit Bericht dessen Zahlen, für
// die letzten limit Läufe.
func (s *Store) BackupRunFigures(ctx context.Context, agentID string, limit int) (map[string]BackupFigures, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, COALESCE(json_extract(report, '$.seconds'), 0), COALESCE(json_extract(report, '$.read.bytes'), 0)
		FROM (SELECT id, report FROM backup_runs WHERE agent_id = ? ORDER BY started_at DESC, id LIMIT ?)
		WHERE CASE WHEN json_valid(report) THEN 1 ELSE 0 END = 1`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]BackupFigures{}
	for rows.Next() {
		var id string
		var f BackupFigures
		if err := rows.Scan(&id, &f.Seconds, &f.Read); err != nil {
			return nil, err
		}
		out[id] = f
	}
	return out, rows.Err()
}

// ErrNotHalted: Der Lauf ist nicht angehalten oder schon freigegeben.
var ErrNotHalted = errors.New("Lauf ist nicht angehalten oder schon freigegeben")

// afterLastDone grenzt auf Läufe nach dem letzten Stand des PCs ein.
const afterLastDone = `ended_at > COALESCE((SELECT MAX(d.ended_at) FROM backup_runs d
	WHERE d.agent_id = backup_runs.agent_id AND d.status = 'done'), 0)`

// ReleaseBackupRun gibt einen angehaltenen Lauf frei (I23): Bis zum
// nächsten Stand beginnen die Läufe des PCs ohne Höchstmenge. Mit Eintrag
// im Audit-Log.
func (s *Store) ReleaseBackupRun(ctx context.Context, a Actor, id string, now time.Time) (BackupRun, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return BackupRun{}, err
	}
	defer tx.Rollback()
	r, err := scanBackupRun(tx.QueryRowContext(ctx, `SELECT `+backupRunCols+` FROM backup_runs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRun{}, ErrNotFound
	}
	if err != nil {
		return BackupRun{}, err
	}
	if r.Status != BackupHalted || !r.ReleasedAt.IsZero() {
		return r, ErrNotHalted
	}
	if _, err := tx.ExecContext(ctx, `UPDATE backup_runs SET released_at = ?, released_by = ? WHERE id = ?`, ms(now), a.User, id); err != nil {
		return r, err
	}
	if err := audit(ctx, tx, now, a, "backup.release", r.AgentID, "Lauf "+id+" freigegeben, nächster Lauf ohne Höchstmenge"); err != nil {
		return r, err
	}
	r.ReleasedAt, r.ReleasedBy = now.Truncate(time.Millisecond).UTC(), a.User
	return r, tx.Commit()
}

// BackupReleased meldet, ob ein angehaltener Lauf des PCs seit seinem
// letzten Stand freigegeben ist.
func (s *Store) BackupReleased(ctx context.Context, agentID string) (bool, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE agent_id = ? AND status = 'halted'
		AND released_at IS NOT NULL AND `+afterLastDone, agentID).Scan(&n)
	return n > 0, err
}

// HaltedBackups liefert je PC den neuesten angehaltenen Lauf ohne Freigabe,
// sofern danach kein Stand mehr kam und keine Freigabe.
func (s *Store) HaltedBackups(ctx context.Context) ([]BackupRun, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+backupRunCols+` FROM backup_runs WHERE status = 'halted' AND released_at IS NULL
		AND `+afterLastDone+` AND NOT EXISTS (SELECT 1 FROM backup_runs f WHERE f.agent_id = backup_runs.agent_id
			AND f.status = 'halted' AND f.released_at IS NOT NULL AND f.ended_at >= backup_runs.ended_at)
		ORDER BY agent_id, ended_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupRun
	for rows.Next() {
		r, err := scanBackupRun(rows)
		if err != nil {
			return nil, err
		}
		if len(out) > 0 && out[len(out)-1].AgentID == r.AgentID {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestBackupRuns liefert je PC den neuesten Lauf und den letzten
// abgeschlossenen, für die Seite Sicherung.
func (s *Store) LatestBackupRuns(ctx context.Context) (latest, done map[string]BackupRun, err error) {
	query := func(q string) (map[string]BackupRun, error) {
		rows, err := s.r.QueryContext(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]BackupRun{}
		for rows.Next() {
			r, err := scanBackupRun(rows)
			if err != nil {
				return nil, err
			}
			if _, seen := out[r.AgentID]; !seen {
				out[r.AgentID] = r
			}
		}
		return out, rows.Err()
	}
	if latest, err = query(`SELECT ` + backupRunCols + ` FROM backup_runs r WHERE started_at =
		(SELECT MAX(x.started_at) FROM backup_runs x WHERE x.agent_id = r.agent_id) ORDER BY agent_id, id`); err != nil {
		return nil, nil, err
	}
	if done, err = query(`SELECT ` + backupRunCols + ` FROM backup_runs r WHERE status = 'done' AND ended_at =
		(SELECT MAX(x.ended_at) FROM backup_runs x WHERE x.agent_id = r.agent_id AND x.status = 'done') ORDER BY agent_id, id`); err != nil {
		return nil, nil, err
	}
	return latest, done, nil
}
