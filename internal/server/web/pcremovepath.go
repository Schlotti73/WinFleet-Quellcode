package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Pfade aus allen Ständen eines PCs entfernen (I20): Der Server schreibt die
// Manifeste ohne den Pfad neu und legt für den PC einen Ausschluss mit
// genau diesem Pfad an, damit er nicht wiederkommt. Frei wird der Platz
// beim Aufräumen nach der Karenz. Bis der Dateibaum eines Stands mit B5
// kommt, gibt der Admin den Pfad ein.

type removePathForm struct {
	ID, Name  string
	Path      string
	Snapshots int // aus health.json, 0 wenn unbekannt
	GraceDays int
}

func (s *Server) removePathTarget(w http.ResponseWriter, r *http.Request) (removePathForm, store.Agent, bool) {
	f := removePathForm{GraceDays: int(repo.DefaultGrace.Hours() / 24)}
	if s.Data == "" {
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
		return f, store.Agent{}, false
	}
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return f, a, false
	} else if err != nil {
		s.fail(w, r, err)
		return f, a, false
	}
	f.ID, f.Name = a.ID, a.Hostname
	if h, err := backuprepo.LoadHealth(s.Data); err == nil {
		for _, p := range h.Stats.PCs {
			if p.PC.String() == a.ID {
				f.Snapshots = p.Snapshots
			}
		}
	}
	return f, a, true
}

// parseRemovePath prüft den Pfad: Laufwerk und mindestens ein Ordner oder
// eine Datei, ohne Platzhalter. Er ist zugleich der Ausschluss danach.
func parseRemovePath(p string) (string, error) {
	p = strings.TrimRight(strings.TrimSpace(p), `\`)
	br, err := protocol.ParseBackupRule(p)
	switch {
	case err != nil:
		return p, fmt.Errorf("Der Pfad passt nicht: %v.", err)
	case br.Kind != protocol.RuleDrive:
		return p, errors.New(`Der Pfad beginnt mit dem Laufwerk, etwa D:\Daten\geheim.txt.`)
	case br.Pattern != "":
		return p, errors.New("Ohne Platzhalter: genau eine Datei oder ein Ordner.")
	case len(br.Dir) == 0:
		return p, errors.New("Ein ganzes Laufwerk lässt sich so nicht entfernen.")
	}
	return string(br.Drive) + p[1:], nil
}

func (s *Server) getRemovePath(w http.ResponseWriter, r *http.Request) {
	f, _, ok := s.removePathTarget(w, r)
	if !ok {
		return
	}
	f.Path = r.URL.Query().Get("pfad") // aus dem Dateibaum eines Stands
	s.render(w, r, http.StatusOK, "pc_remove_path.html", page{Title: "Pfad entfernen", Nav: "pcs", Data: f})
}

func (s *Server) postRemovePath(w http.ResponseWriter, r *http.Request) {
	f, a, ok := s.removePathTarget(w, r)
	if !ok {
		return
	}
	path, err := parseRemovePath(r.PostFormValue("pfad"))
	f.Path = path
	if err != nil {
		s.render(w, r, http.StatusUnprocessableEntity, "pc_remove_path.html", page{Title: "Pfad entfernen", Nav: "pcs", Error: err.Error(), Data: f})
		return
	}
	if !s.confirmPassword(w, r, fmt.Sprintf("Pfad %s aus allen Ständen von %s entfernen", path, a.Hostname), "/pcs/"+a.ID+"#sicherung") {
		return
	}
	pc, err := backup.ParseID(a.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx := r.Context()
	var res backuprepo.PathRemoval
	var rmErr error
	var added bool
	// Ausschluss und Vermerk noch im exklusiven Zugriff: Ein Lauf, der
	// danach beginnt, braucht schon die Policy mit dem Ausschluss.
	err = s.writeRepo(ctx, func(rs *repo.Store) error {
		res, rmErr = backuprepo.RemovePath(ctx, rs, pc, path)
		if res.Snapshots > 0 {
			// Vor UpdateHealth; das holt es nach, falls es hier scheitert.
			if rmErr == nil {
				if err := backuprepo.ForgetPath(ctx, s.Data, rs, pc, path); err != nil {
					s.Log.Warn("Index der Dateinamen", "err", err)
				}
			}
			if herr := backuprepo.UpdateHealth(ctx, s.Data, rs, s.Now()); herr != nil {
				s.Log.Warn("Speicher: Stand nicht gespeichert", "err", herr)
			}
		}
		if rmErr == nil && res.Snapshots == 0 {
			return nil
		}
		detail := fmt.Sprintf("%s aus %d von %d Ständen entfernt, %d Dateien mit %s über alle Stände; frei nach der Karenz, soweit kein anderer Stand die Daten nutzt (%s)",
			path, res.Snapshots, res.Total, res.Files, backuprepo.GB(res.Bytes), rs.Repo.Root())
		if rmErr != nil {
			detail = "abgebrochen: " + rmErr.Error() + "; " + detail
		}
		if err := s.Store.Record(ctx, actor(r), "backup.remove-path", a.ID, detail, s.Now()); err != nil {
			return err
		}
		if err := s.Store.AddRemovedPath(ctx, actor(r), a.ID, path, s.Now()); err != nil {
			return err
		}
		var err error
		added, err = s.addPCRule(r, a.ID, path)
		return err
	})
	if s.repoError(w, r, err) {
		return
	}
	if rmErr != nil {
		s.fail(w, r, rmErr)
		return
	}
	if res.Snapshots == 0 {
		s.render(w, r, http.StatusNotFound, "pc_remove_path.html", page{Title: "Pfad entfernen", Nav: "pcs",
			Error: fmt.Sprintf("%s kommt in keinem der %d Stände vor; nichts geändert.", path, res.Total), Data: f})
		return
	}
	msg := "pfad-entfernt"
	if !added {
		msg = "pfad-entfernt-regel"
	}
	http.Redirect(w, r, fmt.Sprintf("/pcs/%s?ok=%s-%d#sicherung", a.ID, msg, res.Snapshots), http.StatusSeeOther)
}

// addPCRule legt für den PC einen Ausschluss an, wenn er nicht schon
// eigene Regel ist. false: Es gab ihn schon.
func (s *Server) addPCRule(r *http.Request, id, rule string) (bool, error) {
	all, err := s.Store.Settings(r.Context())
	if err != nil {
		return false, err
	}
	var rules []string
	for _, st := range all {
		if st.Scope == store.ScopePC && st.ScopeID == id && st.Key == policy.KeyBackupRules {
			if err := json.Unmarshal(st.Value, &rules); err != nil {
				return false, err
			}
		}
	}
	if slices.ContainsFunc(rules, func(x string) bool { return strings.EqualFold(x, rule) }) {
		return false, nil
	}
	raw, err := json.Marshal(append(rules, rule))
	if err != nil {
		return false, err
	}
	if _, err := s.Store.SetSettings(r.Context(), actor(r), store.ScopePC, id, map[string]json.RawMessage{policy.KeyBackupRules: raw}, s.Now()); err != nil {
		return false, err
	}
	if s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	return true, nil
}
