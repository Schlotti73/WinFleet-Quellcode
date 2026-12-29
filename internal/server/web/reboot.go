package web

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Neustart per Klick (system.reboot). Er wirkt immer, auch außerhalb des
// Wartungsfensters; der Agent warnt angemeldete Nutzer 15 Minuten vorher.
const rebootLifetime = time.Hour

func (s *Server) getReboot(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && a.Status != store.StatusActive) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	text := "Niemand ist angemeldet (Stand des letzten Heartbeats): Der PC startet nach etwa einer Minute neu."
	if a.LoggedOnUsers > 0 {
		text = fmt.Sprintf("%s angemeldet: %s bekommen eine Warnung und der PC startet nach 15 Minuten neu. Ungespeicherte Arbeit kann verloren gehen.",
			plural(a.LoggedOnUsers, "Nutzer ist", "Nutzer sind"), map[bool]string{true: "Er", false: "Sie"}[a.LoggedOnUsers == 1])
	}
	if !a.RebootPending {
		text += " Windows meldet keinen ausstehenden Neustart."
	}
	text += " Ist der PC offline, startet er neu, sobald er sich innerhalb einer Stunde meldet."
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "Neustart", Nav: "pcs", Data: confirmData{
		Heading: "1 PC neu starten?",
		Text:    text,
		Targets: []string{fmt.Sprintf("%s (%s)", a.Hostname, a.ID)},
		Action:  "/pcs/" + a.ID + "/neustart", Button: "Neu starten", Cancel: "/pcs/" + a.ID, Danger: true,
	}})
}

func (s *Server) postReboot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.Store.GetAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && a.Status != store.StatusActive) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	open, err := s.Store.ActiveJob(r.Context(), id, protocol.CmdSystemReboot, s.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !open {
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), id, protocol.CmdSystemReboot, protocol.RebootParams{DelaySeconds: 0}, rebootLifetime); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok=neustart", http.StatusSeeOther)
}
