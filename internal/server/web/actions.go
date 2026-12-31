package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Einstellung des Webinterfaces: wie lange eine Aktion ohne Fehler nach dem
// Ende in der Übersicht stehen bleibt. Sie liegt global in settings, geht
// aber nicht an die PCs: policy.Resolve kennt den Schlüssel nicht und lässt
// ihn aus, die Version der Policy ändert sich also nicht.
const settingActionKeep = "webui.action_keep"

// Wählbare Dauern in Minuten; actionKeepToday heißt bis Mitternacht und ist
// der Standard.
var actionKeepChoices = []int{actionKeepToday, 5, 15, 30, 60}

const (
	actionKeepToday   = 0
	actionKeepDefault = actionKeepToday
)

func actionKeepLabel(n int) string {
	if n == actionKeepToday {
		return "den ganzen Tag"
	}
	return fmt.Sprintf("%d Minuten", n)
}

// actionKeepMinutes liest die Einstellung; fehlt sie oder ist sie ungültig,
// gilt der Standard.
func (s *Server) actionKeepMinutes(ctx context.Context) (int, error) {
	list, err := s.Store.Settings(ctx)
	if err != nil {
		return 0, err
	}
	for _, st := range list {
		if st.Scope != store.ScopeGlobal || st.Key != settingActionKeep {
			continue
		}
		var n int
		if json.Unmarshal(st.Value, &n) == nil && validActionKeep(n) {
			return n, nil
		}
	}
	return actionKeepDefault, nil
}

// actionsSince liefert den Zeitpunkt, ab dem beendete Aktionen ohne Fehler
// noch zu sehen sind.
func (s *Server) actionsSince(ctx context.Context, now time.Time) (time.Time, error) {
	n, err := s.actionKeepMinutes(ctx)
	if n == actionKeepToday {
		y, m, d := now.Local().Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.Local), err
	}
	return now.Add(-time.Duration(n) * time.Minute), err
}

func validActionKeep(n int) bool {
	for _, c := range actionKeepChoices {
		if c == n {
			return true
		}
	}
	return false
}

// postWebSettings speichert die Einstellungen des Webinterfaces (Seite
// Webinterface). Das Audit-Log schreibt SetSettings.
func (s *Server) postWebSettings(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.PostFormValue("action_keep"))
	if err != nil || !validActionKeep(n) {
		s.renderError(w, r, http.StatusBadRequest, "Diese Dauer gibt es nicht.")
		return
	}
	raw, _ := json.Marshal(n)
	if _, err := s.Store.SetSettings(r.Context(), actor(r), store.ScopeGlobal, "", map[string]json.RawMessage{settingActionKeep: raw}, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/einstellungen/webinterface?ok=gespeichert", http.StatusSeeOther)
}

// postDismissAction schließt eine beendete Aktion für alle Konten. Laufende
// Aktionen lassen sich nicht schließen.
func (s *Server) postDismissAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !protocol.ValidCommandID(id) {
		s.renderError(w, r, http.StatusNotFound, textActionGone)
		return
	}
	ctx := r.Context()
	jobs, err := s.Store.RecentJobs(ctx, s.Now().Add(-batchLookback), batchCommands, 20000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var found *batch
	all := groupBatches(jobs, nil, s.Now())
	for i := range all {
		if all[i].ID == id {
			found = &all[i]
		}
	}
	switch {
	case found == nil:
		s.renderError(w, r, http.StatusNotFound, textActionGone)
		return
	case found.Active:
		s.renderError(w, r, http.StatusConflict, "Diese Aktion läuft noch und lässt sich erst schließen, wenn alle PCs fertig sind oder ihre Aufträge verfallen sind.")
		return
	}
	if err := s.Store.Record(ctx, actor(r), store.ActionDismiss, id, found.Label+": "+found.Summary, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, back(r.PostFormValue("zurueck"), "/"), http.StatusSeeOther)
}

const textActionGone = "Diese Aktion gibt es nicht mehr."

// batchesArgs sind die Daten der Teilvorlage "batches" (_batches.html).
type batchesArgs struct {
	List []batch
	CSRF string
	Back string
}
