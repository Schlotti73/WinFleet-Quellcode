package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// SaveUpdateStatus ersetzt den Stand der Suche nach Windows-Updates (E34).
// Ein Stand, der nicht neuer ist als der gespeicherte, wird ignoriert.
// Gemeldet wird, ob gespeichert wurde.
func (s *Store) SaveUpdateStatus(ctx context.Context, agentID string, st protocol.UpdateStatus) (bool, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return false, err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var old string
	err = tx.QueryRowContext(ctx, `SELECT update_status FROM agents WHERE id = ?`, agentID).Scan(&old)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if cur := parseUpdateStatus(old); cur != nil && !st.TriedAt.After(cur.TriedAt) {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET update_status = ? WHERE id = ?`, string(b), agentID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func parseUpdateStatus(s string) *protocol.UpdateStatus {
	var st protocol.UpdateStatus
	if s == "" || json.Unmarshal([]byte(s), &st) != nil {
		return nil
	}
	return &st
}
