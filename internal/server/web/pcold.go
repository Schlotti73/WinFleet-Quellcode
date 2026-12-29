package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Neuaufsetzen von Hand (B5, S17): Ein neu aufgesetzter PC hat eine neue ID.
// Ein Admin ordnet ihm hier den alten PC zu, mit Passwort (I16). Danach
// lassen sich dessen Stände vom neuen PC aus durchsuchen und zurückschreiben,
// Letzteres nur, solange am neuen PC der Vermerk aus restore-allow gilt.

type oldPCPage struct {
	PC      store.Agent
	Source  *store.RestoreSource // nil ohne Zuordnung
	Allowed bool                 // Vermerk am PC gilt
	Snaps   []repo.Snapshot      // Stände des alten PCs, neueste zuerst
	Choices []oldPC              // zur Wahl, ohne Zuordnung
	Active  int                  // PCs mit Ständen, die noch nicht gesperrt sind
}

// oldPC ist ein gesperrter oder gelöschter PC mit Ständen im Repository.
type oldPC struct {
	ID, Name  string
	Gone      bool
	Snapshots int
	Logical   int64
	Last      time.Time
	SameName  bool // heißt wie der neue PC, steht darum oben
}

// oldPCTarget liefert den aktiven PC aus der Adresse.
func (s *Server) oldPCTarget(w http.ResponseWriter, r *http.Request) (store.Agent, bool) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound) || (err == nil && a.Status != store.StatusActive):
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
	case err != nil:
		s.fail(w, r, err)
	case s.Data == "":
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
	default:
		return a, true
	}
	return a, false
}

func (s *Server) getOldPC(w http.ResponseWriter, r *http.Request) {
	a, ok := s.oldPCTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p := oldPCPage{PC: a, Allowed: a.RestoreUntil.After(s.Now())}
	src, err := s.Store.RestoreSource(ctx, a.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err)
		return
	}
	if err == nil {
		p.Source = &src
	}
	names, status, err := s.oldPCNames(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h, err := backuprepo.LoadHealth(s.Data)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if background(r) {
		// refresh.js tauscht nur den oberen Abschnitt; dafür bleiben Index und
		// Sicherungsplatte in Ruhe.
		s.render(w, r, http.StatusOK, "pc_old.html", page{Title: "Alter PC von " + a.Hostname, Nav: "pcs", Data: p})
		return
	}
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		if p.Source != nil {
			pc, err := backup.ParseID(src.SourceID)
			if err != nil {
				return err
			}
			p.Snaps, err = rs.Index.Snapshots(ctx, pc)
			slices.Reverse(p.Snaps)
			return err
		}
		for _, x := range h.Stats.PCs {
			id := x.PC.String()
			if id == a.ID {
				continue
			}
			snaps, err := rs.Index.Snapshots(ctx, x.PC)
			if err != nil {
				return err
			}
			if len(snaps) == 0 {
				continue
			}
			if status[id] == store.StatusActive {
				p.Active++
				continue
			}
			c := oldPC{ID: id, Name: cmp.Or(names[id], "PC "+id[:8]), Gone: status[id] == "", Snapshots: len(snaps),
				Logical: x.Logical, Last: snaps[len(snaps)-1].Created}
			c.SameName = strings.EqualFold(c.Name, a.Hostname)
			p.Choices = append(p.Choices, c)
		}
		return nil
	})
	if s.repoError(w, r, err) {
		return
	}
	slices.SortFunc(p.Choices, func(x, y oldPC) int {
		if x.SameName != y.SameName {
			if x.SameName {
				return -1
			}
			return 1
		}
		return y.Last.Compare(x.Last)
	})
	s.render(w, r, http.StatusOK, "pc_old.html", page{Title: "Alter PC von " + a.Hostname, Nav: "pcs", Message: flash(r), Data: p})
}

// oldPCNames liefert Namen und Status aller PCs; die Namen gelöschter kommen
// aus dem Audit-Log, im Manifest steht keiner.
func (s *Server) oldPCNames(r *http.Request) (names, status map[string]string, err error) {
	names, status = map[string]string{}, map[string]string{}
	entries, err := s.Store.AuditFor(r.Context(), []string{"agent.delete"}, 1000)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if name, _, ok := strings.Cut(e.Detail, " gelöscht,"); ok && names[e.Target] == "" {
			names[e.Target] = name
		}
	}
	agents, err := s.Store.ListAgents(r.Context())
	if err != nil {
		return nil, nil, err
	}
	for _, a := range agents {
		names[a.ID], status[a.ID] = a.Hostname, a.Status
	}
	return names, status, nil
}

// postOldPC ordnet den gewählten alten PC zu.
func (s *Server) postOldPC(w http.ResponseWriter, r *http.Request) {
	a, ok := s.oldPCTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	self := "/pcs/" + a.ID + "/alter-pc"
	old, err := backup.ParseID(r.PostFormValue("alt"))
	if err != nil || old.String() == a.ID {
		s.renderError(w, r, http.StatusBadRequest, "Kein alter PC gewählt.")
		return
	}
	// Nur PCs mit Ständen: Eine erfundene ID ergäbe eine Zuordnung ins Leere.
	var snaps []repo.Snapshot
	err = s.readRepo(ctx, func(rs *repo.Store) (err error) {
		snaps, err = rs.Index.Snapshots(ctx, old)
		return err
	})
	if s.repoError(w, r, err) {
		return
	}
	if len(snaps) == 0 {
		s.renderError(w, r, http.StatusNotFound, "Von diesem PC liegt kein Stand im Repository.")
		return
	}
	names, _, err := s.oldPCNames(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := cmp.Or(names[old.String()], "PC "+old.String()[:8])
	if !s.confirmPassword(w, r, name+" als alten PC von "+a.Hostname+" zuordnen", self) {
		return
	}
	err = s.Store.SetRestoreSource(ctx, actor(r), a.ID, old.String(), name, s.Now())
	if errors.Is(err, store.ErrSourceActive) {
		s.renderError(w, r, http.StatusConflict, name+" ist noch aktiv. Sperren Sie den alten PC zuerst; seine Stände bleiben dabei erhalten.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, self+"?ok=alter-pc", http.StatusSeeOther)
}

func (s *Server) postOldPCClear(w http.ResponseWriter, r *http.Request) {
	a, ok := s.oldPCTarget(w, r)
	if !ok {
		return
	}
	if err := s.Store.ClearRestoreSource(r.Context(), actor(r), a.ID, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs/"+a.ID+"/alter-pc?ok=alter-pc-aufgehoben", http.StatusSeeOther)
}

// snapshotOwner nennt den PC, dem der Stand gehört: a selbst oder der ihm
// zugeordnete alte PC. foreign ist dessen Name, leer bei eigenen Ständen.
func (s *Server) snapshotOwner(r *http.Request, a store.Agent, pc, snap backup.ID) (owner backup.ID, foreign string, err error) {
	src, err := s.Store.RestoreSource(r.Context(), a.ID)
	if errors.Is(err, store.ErrNotFound) {
		return pc, "", nil
	}
	if err != nil {
		return pc, "", err
	}
	owner = pc
	// Der Index der Dateinamen weiß es, ohne das Repository zu öffnen.
	if old, perr := backup.ParseID(src.SourceID); perr == nil {
		if x := s.files(r.Context()); x != nil {
			defer x.Close()
			for _, id := range []backup.ID{old, pc} {
				list, err := x.Snaps(r.Context(), id)
				if err == nil && slices.ContainsFunc(list, func(p fileindex.Snap) bool { return p.ID == snap }) {
					if id == old {
						return old, src.SourceName, nil
					}
					return pc, "", nil
				}
			}
		}
	}
	err = s.readRepo(r.Context(), func(rs *repo.Store) error {
		h, err := rs.Repo.ReadSnapshot(snap)
		if err == nil && h.PC.String() == src.SourceID {
			owner, foreign = h.PC, src.SourceName
		}
		return err
	})
	return owner, foreign, err
}
