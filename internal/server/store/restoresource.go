package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Zuordnung eines neu aufgesetzten PCs zu seinem alten (B5, S17). Beide IDs
// bleiben getrennt; der neue PC darf nur lesen, und auch das nur für einen
// Auftrag und solange sein lokaler Vermerk gilt (backuprun).

// RestoreSource ist der alte PC, aus dessen Ständen ein PC lesen darf.
type RestoreSource struct {
	AgentID, SourceID, SourceName string
	CreatedAt                     time.Time
	CreatedBy                     string
}

// ErrSourceActive: Der alte PC ist noch aktiv. Zuordnen geht erst nach dem
// Sperren, sonst läse ein PC die Daten eines anderen im laufenden Betrieb.
var ErrSourceActive = errors.New("der alte PC ist noch nicht gesperrt")

// RestoreSource liefert die Zuordnung eines PCs, sonst ErrNotFound.
func (s *Store) RestoreSource(ctx context.Context, agentID string) (RestoreSource, error) {
	r := RestoreSource{AgentID: agentID}
	var at sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT source_id, source_name, created_at, created_by FROM restore_sources WHERE agent_id = ?`, agentID).
		Scan(&r.SourceID, &r.SourceName, &at, &r.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	r.CreatedAt = fromMS(at)
	return r, err
}

// SetRestoreSource ordnet dem aktiven PC agentID den alten PC sourceID zu;
// eine bestehende Zuordnung wird ersetzt. Der alte PC muss gesperrt oder
// gelöscht sein.
func (s *Store) SetRestoreSource(ctx context.Context, a Actor, agentID, sourceID, sourceName string, now time.Time) error {
	if agentID == sourceID {
		return errors.New("ein PC kann nicht sein eigener alter PC sein")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var host, status string
	err = tx.QueryRowContext(ctx, `SELECT hostname, status FROM agents WHERE id = ?`, agentID).Scan(&host, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != StatusActive {
		return ErrAgentInactive
	}
	err = tx.QueryRowContext(ctx, `SELECT status FROM agents WHERE id = ?`, sourceID).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows): // gelöscht
	case err != nil:
		return err
	case status != StatusRevoked:
		return ErrSourceActive
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO restore_sources(agent_id, source_id, source_name, created_at, created_by) VALUES(?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET source_id = excluded.source_id, source_name = excluded.source_name,
		created_at = excluded.created_at, created_by = excluded.created_by`, agentID, sourceID, sourceName, ms(now), a.User); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "backup.restore-source", agentID,
		fmt.Sprintf("%s darf aus den Ständen von %s (%s) zurückschreiben, solange der Vermerk am PC gilt", host, sourceName, sourceID)); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearRestoreSource hebt die Zuordnung auf; ohne eine tut es nichts.
func (s *Store) ClearRestoreSource(ctx context.Context, a Actor, agentID string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM restore_sources WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	if err := audit(ctx, tx, now, a, "backup.restore-source", agentID, "Zuordnung zum alten PC aufgehoben"); err != nil {
		return err
	}
	return tx.Commit()
}

// SetRestoreAllow hält den Vermerk fest, den der Agent meldet, mit Eintrag im
// Audit-Log. Er gilt höchstens protocol.RestoreAllowFor ab jetzt, gleich was
// die Uhr des PCs sagt; until null hebt ihn auf.
func (s *Store) SetRestoreAllow(ctx context.Context, a Actor, agentID string, until time.Time, detail string, now time.Time) error {
	if limit := now.Add(protocol.RestoreAllowFor); until.After(limit) {
		until = limit
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET restore_until = ? WHERE id = ?`, nullMS(until), agentID); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "backup.restore-allow", agentID, detail); err != nil {
		return err
	}
	return tx.Commit()
}
