package api

import (
	"fmt"
	"net/http"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// handleRestoreAllow schreibt den lokalen Vermerk für den Modus original
// ins Audit-Log und merkt sich sein Ende (S8, S17). Gesetzt und durchgesetzt
// wird er am PC; der Server lässt damit nur das Lesen aus den Ständen eines
// zugeordneten alten PCs zu und nennt ihn im Webinterface.
func (s *Server) handleRestoreAllow(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var req protocol.RestoreAllow
	if !decode(w, r, 4<<10, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	detail := fmt.Sprintf("Vermerk für Restore im Modus original am PC aufgehoben von %s (%s)", req.By, req.SetAt.UTC().Format("2006-01-02 15:04 MST"))
	if !req.Until.IsZero() {
		detail = fmt.Sprintf("Vermerk für Restore im Modus original am PC gesetzt von %s, gilt bis %s", req.By, req.Until.UTC().Format("2006-01-02 15:04 MST"))
	}
	if err := s.Store.SetRestoreAllow(r.Context(), store.Actor{User: "agent:" + ac.id, IP: clientIP(r)}, ac.id, req.Until, detail, s.Now()); err != nil {
		s.Log.Error("Vermerk ins Audit-Log", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
