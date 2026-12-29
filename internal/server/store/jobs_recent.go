package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RecentJobs liefert Aufträge mit diesen Namen, angelegt ab since, älteste
// zuerst und ohne Ergebnisdaten (aber mit AckedAt und FinishedAt). Höchstens
// limit, dann die neuesten.
func (s *Store) RecentJobs(ctx context.Context, since time.Time, names []protocol.Name, limit int) ([]Job, error) {
	if len(names) == 0 {
		return nil, nil
	}
	args := []any{ms(since)}
	for _, n := range names {
		args = append(args, string(n))
	}
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, `SELECT id, agent_id, name, params, issued_at, expires_at, status, created_by, error, detail,
		acked_at, finished_at
		FROM jobs WHERE issued_at >= ? AND name IN (?`+strings.Repeat(",?", len(names)-1)+`)
		ORDER BY issued_at DESC, id LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		var name, params string
		var issued, expires, acked, finished sql.NullInt64
		if err := rows.Scan(&j.Command.ID, &j.AgentID, &name, &params, &issued, &expires, &j.Status, &j.CreatedBy,
			&j.Error, &j.Detail, &acked, &finished); err != nil {
			return nil, err
		}
		j.AckedAt, j.FinishedAt = fromMS(acked), fromMS(finished)
		j.Command.Name = protocol.Name(name)
		if params != "" {
			j.Command.Params = json.RawMessage(params)
		}
		j.Command.IssuedAt, j.Command.ExpiresAt = fromMS(issued), fromMS(expires)
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, k := 0, len(out)-1; i < k; i, k = i+1, k-1 {
		out[i], out[k] = out[k], out[i]
	}
	return out, nil
}

// ActionDismiss steht im Audit-Log, wenn jemand eine beendete Aktion in der
// Übersicht schließt. Ziel ist die ID des ersten Auftrags der Aktion. Eine
// Aktion hat keine eigene Tabelle; das Audit-Log hält fest, wer sie wann
// geschlossen hat, ohne Migration.
const ActionDismiss = "action.dismiss"

// DismissedActions liefert je geschlossener Aktion (ID des ersten Auftrags)
// den Zeitpunkt, zu dem sie zuletzt geschlossen wurde, ab since.
func (s *Store) DismissedActions(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT target, max(at) FROM audit_log WHERE action = ? AND at >= ? GROUP BY target`,
		ActionDismiss, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var target string
		var at int64
		if err := rows.Scan(&target, &at); err != nil {
			return nil, err
		}
		out[target] = time.UnixMilli(at).UTC()
	}
	return out, rows.Err()
}
