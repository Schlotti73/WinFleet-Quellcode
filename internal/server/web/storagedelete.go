package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// „Sicherungen dieses PCs löschen“ (I19) für gesperrte und gelöschte PCs:
// Bestätigung mit dem Namen (bei gelöschten PCs der ID, weil das Manifest
// keinen Namen trägt) und dem Passwort (I16). Die Stände kommen in die
// Karenz; der Platz wird beim Aufräumen danach frei.

type storageDeleteForm struct {
	ID        string
	Name      string // Name des PCs oder die ID bei gelöschten PCs
	Gone      bool   // der PC ist schon gelöscht
	Snapshots int
	Logical   int64
	Own       int64
	GraceDays int
}

// storageDeleteTarget prüft den PC und füllt das Formular aus health.json.
func (s *Server) storageDeleteTarget(w http.ResponseWriter, r *http.Request) (storageDeleteForm, backup.ID, bool) {
	var f storageDeleteForm
	if s.Data == "" {
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
		return f, backup.ID{}, false
	}
	pc, err := backup.ParseID(r.PathValue("pc"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Unbekannter PC.")
		return f, pc, false
	}
	f.ID, f.Name, f.GraceDays = pc.String(), pc.String(), int(repo.DefaultGrace.Hours()/24)
	a, err := s.Store.GetAgent(r.Context(), pc.String())
	switch {
	case errors.Is(err, store.ErrNotFound):
		f.Gone = true
	case err != nil:
		s.fail(w, r, err)
		return f, pc, false
	case a.Status != store.StatusRevoked:
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("%s ist nicht gesperrt. Sicherungen löschen geht nur bei gesperrten oder gelöschten PCs.", a.Hostname))
		return f, pc, false
	default:
		f.Name = a.Hostname
	}
	if h, err := backuprepo.LoadHealth(s.Data); err == nil {
		for _, p := range h.Stats.PCs {
			if p.PC == pc {
				f.Snapshots, f.Logical, f.Own = p.Snapshots, p.Logical, p.Own
			}
		}
	}
	return f, pc, true
}

func (s *Server) getStorageDelete(w http.ResponseWriter, r *http.Request) {
	f, _, ok := s.storageDeleteTarget(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "storage_delete.html", page{Title: "Sicherungen löschen", Nav: "storage", Data: f})
}

func (s *Server) postStorageDelete(w http.ResponseWriter, r *http.Request) {
	f, pc, ok := s.storageDeleteTarget(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("bestaetigung")), f.Name) {
		s.render(w, r, http.StatusUnprocessableEntity, "storage_delete.html", page{Title: "Sicherungen löschen", Nav: "storage",
			Error: "Die Bestätigung stimmt nicht; nichts gelöscht.", Data: f})
		return
	}
	if !s.confirmPassword(w, r, "Sicherungen von "+f.Name+" löschen", "/speicher") {
		return
	}
	ctx := r.Context()
	var snaps backuprepo.PCSnapshots
	var delErr error
	err := s.writeRepo(ctx, func(rs *repo.Store) error {
		snaps, delErr = backuprepo.DeletePC(ctx, rs, pc, s.Now())
		detail := fmt.Sprintf("%s: %d Stände in die Karenz, %s", f.Name, len(snaps.IDs), backuprepo.GB(snaps.Size))
		if delErr != nil {
			detail = "abgebrochen: " + delErr.Error() + "; " + detail
		}
		if herr := backuprepo.UpdateHealth(ctx, s.Data, rs, s.Now()); herr != nil {
			s.Log.Warn("Speicher: Stand nicht gespeichert", "err", herr)
		}
		return s.Store.Record(ctx, actor(r), "backup-repo.delete-pc", pc.String(), detail+" ("+rs.Repo.Root()+")", s.Now())
	})
	if s.repoError(w, r, err) {
		return
	}
	if delErr != nil {
		s.fail(w, r, delErr)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/speicher?ok=pc-geloescht-%d", len(snaps.IDs)), http.StatusSeeOther)
}
