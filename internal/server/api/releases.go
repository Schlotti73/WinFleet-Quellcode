package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
)

// handleKeyChanges liefert die Schlüsselwechsel (E27). Jeder Agent prüft sie
// selbst gegen seinen eingebauten Notfallschlüssel.
func (s *Server) handleKeyChanges(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	l := release.KeyChangeList{Changes: []release.Envelope{}}
	if s.Releases != nil {
		envs, err := s.Releases.KeyChanges()
		if err != nil {
			s.Log.Error("Schlüsselwechsel lesen", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
			return
		}
		if envs != nil {
			l.Changes = envs
		}
	}
	writeJSON(w, http.StatusOK, l)
}

// handleReleaseManifest liefert ein signiertes Manifest. Der Agent prüft die
// Signatur selbst; der Server ist nur der Bote.
func (s *Server) handleReleaseManifest(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Releases == nil {
		writeError(w, http.StatusNotFound, "release_not_found", "keine Releases auf diesem Server")
		return
	}
	kind, version := r.PathValue("kind"), r.PathValue("version")
	e, err := s.Releases.Envelope(kind, version)
	switch {
	case errors.Is(err, releases.ErrNotFound):
		writeError(w, http.StatusNotFound, "release_not_found", "Release unbekannt")
		return
	case err != nil:
		s.Log.Error("Manifest lesen", "art", kind, "version", version, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	s.Log.Info("Manifest abgerufen", "agent", ac.id, "art", kind, "version", version)
	writeJSON(w, http.StatusOK, e)
}

// handleReleaseFile liefert die Datei eines Releases. Ein Laufzeitpaket ist
// über 100 MB groß; die Schreibfrist der Verbindung wird dafür verlängert.
func (s *Server) handleReleaseFile(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	if s.Releases == nil {
		writeError(w, http.StatusNotFound, "release_not_found", "keine Releases auf diesem Server")
		return
	}
	kind, version := r.PathValue("kind"), r.PathValue("version")
	f, err := s.Releases.File(kind, version)
	switch {
	case errors.Is(err, releases.ErrNotFound):
		writeError(w, http.StatusNotFound, "release_not_found", "Release unbekannt")
		return
	case err != nil:
		s.Log.Error("Release-Datei öffnen", "art", kind, "version", version, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour))
	s.Log.Info("Release-Datei abgerufen", "agent", ac.id, "art", kind, "version", version, "bytes", info.Size())
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, f); err != nil && r.Context().Err() == nil {
			s.Log.Warn("Release-Datei abgebrochen", "agent", ac.id, "err", err)
		}
	}
}
