package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// ErrRestoreOriginal: Der Modus original braucht den Vermerk am PC (S8). Der
// Agent prüft ihn selbst; hier spart es einen Auftrag, der nur scheitern kann.
var ErrRestoreOriginal = errors.New("Zurückschreiben an den alten Ort geht nur mit dem Vermerk am PC: dort als Administrator winfleet-agent restore-allow ausführen")

// CheckBackupCommand prüft, ob der Server einen Befehl backup.* für den PC
// anlegen darf: nur mit aktiver Sicherung und passendem Agent (E21, I5).
// Andere Befehle lässt es durch.
func CheckBackupCommand(ctx context.Context, st *store.Store, agentID string, c protocol.Command) error {
	if c.Name != protocol.CmdBackupRun && c.Name != protocol.CmdBackupRestore {
		return nil
	}
	p, err := c.Validate(c.IssuedAt)
	if err != nil {
		return err
	}
	if rp, ok := p.(*protocol.BackupRestoreParams); ok && rp.Mode != protocol.RestoreFolder {
		a, err := st.GetAgent(ctx, agentID)
		if err != nil {
			return err
		}
		if !a.RestoreUntil.After(c.IssuedAt) {
			return ErrRestoreOriginal
		}
	}
	b, err := policy.BackupForAgent(ctx, st, agentID)
	if err != nil {
		return err
	}
	if !b.Active() {
		return ErrBackupOff
	}
	return nil
}

// restoreListTimeout: So lange darf die Liste eines großen Stands dauern.
const restoreListTimeout = 15 * time.Minute

func (s *Server) handleRestoreList(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Backup == nil {
		writeError(w, http.StatusServiceUnavailable, protocol.ErrCodeBackupRepo, "Sicherung in diesem Server nicht eingerichtet")
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(restoreListTimeout))
	started := false
	err := s.Backup.RestoreList(r.Context(), ac.id, r.PathValue("job"), func() io.Writer {
		started = true
		w.Header().Set("Content-Type", protocol.RestoreListContentType)
		return w
	})
	switch {
	case err == nil:
	case started:
		// Der Liste fehlt die Endzeile; der Agent holt sie neu.
		s.Log.Warn("Restore: Liste abgebrochen", "agent", ac.id, "auftrag", r.PathValue("job"), "err", err)
	default:
		s.backupError(w, r, ac, err)
	}
}

func (s *Server) handleRestoreChunk(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Backup == nil {
		writeError(w, http.StatusServiceUnavailable, protocol.ErrCodeBackupRepo, "Sicherung in diesem Server nicht eingerichtet")
		return
	}
	b, err := s.Backup.RestoreChunk(r.Context(), ac.id, r.PathValue("job"), r.PathValue("hash"))
	if err != nil {
		s.backupError(w, r, ac, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}
