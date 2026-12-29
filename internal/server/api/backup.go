package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
)

// Upload-Weg der Datensicherung (S7). Nur Anhängen: Es gibt keinen Pfad zum
// Auflisten oder Löschen, und Lesen geht nur für einen laufenden Auftrag
// backup.restore (restore.go). Gesperrte PCs weist requireAgent ab.

func (s *Server) handleBackupBegin(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Backup == nil {
		writeError(w, http.StatusServiceUnavailable, protocol.ErrCodeBackupRepo, "Sicherung in diesem Server nicht eingerichtet")
		return
	}
	var req protocol.BackupBeginRequest
	if !decode(w, r, protocol.MaxBackupRequestBytes, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := s.Backup.Begin(r.Context(), ac.id, req)
	if err != nil {
		s.backupError(w, r, ac, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBackupStep(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Backup == nil {
		writeError(w, http.StatusServiceUnavailable, protocol.ErrCodeBackupRepo, "Sicherung in diesem Server nicht eingerichtet")
		return
	}
	run := r.PathValue("run")
	if !protocol.ValidCommandID(run) {
		writeError(w, http.StatusNotFound, protocol.ErrCodeBackupRun, "Lauf unbekannt")
		return
	}
	ctx := r.Context()
	// Das Zeitlimit des Ports gilt hier nicht: Läuft es über HTTP/2 ab, endet
	// auch der Kontext der Anfrage, und ein Abschluss bricht mittendrin ab.
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(protocol.BackupStepTimeout + time.Minute))
	switch r.PathValue("step") {
	case protocol.BackupStepHave:
		var req protocol.BackupHaveRequest
		if !decode(w, r, protocol.MaxBackupRequestBytes, &req) {
			return
		}
		if err := req.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		resp, err := s.Backup.Have(ctx, ac.id, run, req)
		if err != nil {
			s.backupError(w, r, ac, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case protocol.BackupStepPack:
		if r.Header.Get("Content-Type") != protocol.BackupPackContentType {
			writeError(w, http.StatusUnsupportedMediaType, "invalid_request", "Content-Type muss "+protocol.BackupPackContentType+" sein")
			return
		}
		// Ein Pack braucht mit Bandbreitengrenze (S7) länger als das
		// Zeitlimit des Ports; nur hier gilt BackupPackTimeout.
		rc.SetReadDeadline(time.Now().Add(protocol.BackupPackTimeout))
		rc.SetWriteDeadline(time.Now().Add(protocol.BackupPackTimeout + time.Minute))
		resp, err := s.Backup.Pack(ctx, ac.id, run, http.MaxBytesReader(w, r.Body, protocol.MaxBackupPackBody))
		if err != nil {
			s.backupError(w, r, ac, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case protocol.BackupStepProgress:
		var p protocol.BackupProgress
		if !decode(w, r, protocol.MaxBackupProgressBytes, &p) {
			return
		}
		if err := p.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err := s.Backup.Progress(ctx, ac.id, run, p); err != nil {
			s.backupError(w, r, ac, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case protocol.BackupStepCommit:
		var req protocol.BackupCommitRequest
		if !decode(w, r, protocol.MaxBackupRequestBytes, &req) {
			return
		}
		if err := req.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		resp, err := s.Backup.Commit(ctx, ac.id, run, req)
		if err != nil {
			s.backupError(w, r, ac, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case protocol.BackupStepEnd:
		var req protocol.BackupEndRequest
		if !decode(w, r, protocol.MaxBackupRequestBytes, &req) {
			return
		}
		if err := req.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err := s.Backup.End(ctx, ac.id, run, req); err != nil {
			s.backupError(w, r, ac, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusNotFound, "not_found", "unbekannter Pfad")
	}
}

func (s *Server) backupError(w http.ResponseWriter, r *http.Request, ac agentCtx, err error) {
	var be *backuprun.Error
	if errors.As(err, &be) {
		if be.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(be.RetryAfter))
		}
		writeError(w, be.Status, be.Code, be.Msg)
		return
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, protocol.ErrCodeBackupData, "Pack zu groß")
		return
	}
	if r.Context().Err() == nil {
		s.Log.Error("Sicherung", "agent", ac.id, "pfad", r.URL.Path, "err", err)
	}
	writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
}
