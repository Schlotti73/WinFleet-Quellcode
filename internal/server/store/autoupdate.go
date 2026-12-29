package store

import (
	"context"
	"encoding/json"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// SaveAutoUpdate ersetzt den Zustand der automatischen Installation von
// Windows (E36).
func (s *Store) SaveAutoUpdate(ctx context.Context, agentID string, st protocol.AutoUpdateStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	res, err := s.w.ExecContext(ctx, `UPDATE agents SET auto_update = ? WHERE id = ?`, string(b), agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func parseAutoUpdate(s string) *protocol.AutoUpdateStatus {
	var st protocol.AutoUpdateStatus
	if s == "" || json.Unmarshal([]byte(s), &st) != nil {
		return nil
	}
	return &st
}
