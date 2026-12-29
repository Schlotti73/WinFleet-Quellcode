package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// ActiveJob meldet, ob für den Agent schon ein Auftrag mit diesem Namen
// offen ist (wartet, zugestellt oder läuft).
func (s *Store) ActiveJob(ctx context.Context, agentID string, name protocol.Name, now time.Time) (bool, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE agent_id = ? AND name = ?
		AND status IN ('pending', 'delivered', 'accepted') AND expires_at > ?`, agentID, string(name), ms(now)).Scan(&n)
	return n > 0, err
}

// cancelShown: So lange nach der Bestätigung durch den Agent gilt ein Lauf
// noch als „wird abgebrochen“. Er endet spätestens nach 2 Minuten; danach
// meldet der Agent sich nicht mehr, und ein neuer Versuch soll möglich sein.
const cancelShown = 5 * time.Minute

// CancelledBackups liefert die IDs der Sicherungsläufe, für die ein
// backup.cancel offen oder gerade ausgeführt ist (E38).
func (s *Store) CancelledBackups(ctx context.Context, now time.Time) (map[string]bool, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT COALESCE(json_extract(params, '$.run'), '') FROM jobs WHERE name = ?
		AND ((status IN ('pending', 'delivered', 'accepted') AND expires_at > ?) OR (status = 'done' AND finished_at > ?))`,
		string(protocol.CmdBackupCancel), ms(now), ms(now.Add(-cancelShown)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var run string
		if err := rows.Scan(&run); err != nil {
			return nil, err
		}
		out[run] = true
	}
	return out, rows.Err()
}

// PendingRemovals liefert die Kennungen der Programme, für die auf dem PC ein
// software.remove offen ist (E40).
func (s *Store) PendingRemovals(ctx context.Context, agentID string, now time.Time) (map[string]bool, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT COALESCE(json_extract(params, '$.entry'), '') FROM jobs WHERE agent_id = ? AND name = ?
		AND status IN ('pending', 'delivered', 'accepted') AND expires_at > ?`, agentID, string(protocol.CmdSoftwareRemove), ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var entry string
		if err := rows.Scan(&entry); err != nil {
			return nil, err
		}
		out[entry] = true
	}
	return out, rows.Err()
}

// ListJobs liefert die neuesten Aufträge eines Agents, ohne Ergebnisdaten.
func (s *Store) ListJobs(ctx context.Context, agentID string, limit int) ([]Job, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name, params, issued_at, expires_at, status, created_by,
		delivered_at, deliveries, acked_at, error, detail, started_at, finished_at FROM jobs
		WHERE agent_id = ? ORDER BY issued_at DESC, id LIMIT ?`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j := Job{AgentID: agentID}
		var name, params string
		var issued, expires, delivered, acked, started, finished sql.NullInt64
		if err := rows.Scan(&j.Command.ID, &name, &params, &issued, &expires, &j.Status, &j.CreatedBy,
			&delivered, &j.Deliveries, &acked, &j.Error, &j.Detail, &started, &finished); err != nil {
			return nil, err
		}
		j.Command.Name = protocol.Name(name)
		if params != "" {
			j.Command.Params = json.RawMessage(params)
		}
		j.Command.IssuedAt, j.Command.ExpiresAt = fromMS(issued), fromMS(expires)
		j.DeliveredAt, j.AckedAt = fromMS(delivered), fromMS(acked)
		j.StartedAt, j.FinishedAt = fromMS(started), fromMS(finished)
		out = append(out, j)
	}
	return out, rows.Err()
}
