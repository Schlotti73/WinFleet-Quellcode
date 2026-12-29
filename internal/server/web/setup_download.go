package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// setupOffer beschreibt das Setup auf der Token-Seite.
type setupOffer struct {
	release.Setup          // leer: kein Setup zum Download
	Unapproved    []string // Setups, deren Release nicht freigegeben ist
	SizeMB        string
}

// setupOffer wählt das Setup der höchsten freigegebenen und geprüften
// Agent-Version. Die Signatur des Manifests wird dabei geprüft, die Datei
// erst beim Download.
func (s *Server) setupOffer(ctx context.Context) setupOffer {
	var o setupOffer
	if s.Releases == nil {
		return o
	}
	versions, err := s.Releases.Setups()
	if err != nil {
		s.Log.Warn("Setups nicht lesbar", "err", err)
		return o
	}
	rels, err := s.Store.AgentReleases(ctx)
	if err != nil {
		s.Log.Warn("Releases nicht lesbar", "err", err)
		return o
	}
	approved := map[string]bool{}
	for _, r := range rels {
		approved[r.Version] = r.Verified && !r.ApprovedAt.IsZero()
	}
	for _, v := range versions {
		if !approved[v] {
			o.Unapproved = append(o.Unapproved, v)
			continue
		}
		if o.Version != "" && release.Compare(v, o.Version) <= 0 {
			continue
		}
		sm, err := s.Releases.Setup(v)
		if err != nil {
			s.Log.Warn("Setup-Manifest abgelehnt", "version", v, "err", err)
			continue
		}
		o.Setup = sm
	}
	if o.Size > 0 {
		o.SizeMB = strconv.FormatFloat(float64(o.Size)/(1<<20), 'f', 1, 64)
	}
	return o
}

// getSetupDownload liefert das MSI einer freigegebenen Version. OpenSetup prüft vor
// dem Senden Signatur, Größe und SHA-256; was nicht passt, verlässt den
// Server nicht.
func (s *Server) getSetupDownload(w http.ResponseWriter, r *http.Request) {
	const missing = "Für diese Version gibt es kein freigegebenes Setup."
	version := r.PathValue("version")
	if s.Releases == nil {
		s.renderError(w, r, http.StatusNotFound, missing)
		return
	}
	rel, err := s.Store.GetAgentRelease(r.Context(), version)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!rel.Verified || rel.ApprovedAt.IsZero())) {
		s.renderError(w, r, http.StatusNotFound, missing)
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	f, sm, err := s.Releases.OpenSetup(version)
	if errors.Is(err, releases.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, missing)
		return
	} else if err != nil {
		s.Log.Error("Setup nicht ausgeliefert", "version", version, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Das Setup passt nicht zu seinem signierten Manifest und wird nicht ausgeliefert. Einzelheiten stehen im Server-Log.")
		return
	}
	defer f.Close()
	if err := s.Store.Record(r.Context(), actor(r), "setup.download", "setup:"+version,
		fmt.Sprintf("%s, %d Byte, SHA-256 %s", sm.File, sm.Size, sm.SHA256), s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	// Etwa 120 MB: länger als die übliche Schreibfrist des Webservers.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute)); err != nil {
		s.Log.Warn("Schreibfrist nicht verlängert", "err", err)
	}
	h := w.Header()
	h.Set("Content-Type", "application/x-msi")
	h.Set("Content-Disposition", `attachment; filename="`+sm.File+`"`)
	h.Set("Content-Length", strconv.FormatInt(sm.Size, 10))
	h.Set("Cache-Control", "no-store")
	if _, err := io.Copy(w, f); err != nil {
		s.Log.Warn("Setup-Download abgebrochen", "version", version, "err", err)
	}
}
