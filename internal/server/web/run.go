package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Laufzeit der Aufträge aus dem Webinterface. Ein „jetzt“ ausgelöster Lauf
// soll nicht Tage später überraschend starten.
const (
	runNowLifetime    = 2 * time.Hour
	inventoryLifetime = time.Hour
	defenderLifetime  = time.Hour
)

// offeredParts sind die Teile, die die Oberfläche anbietet.
var offeredParts = map[protocol.Part]bool{protocol.PartWinget: true, protocol.PartWU: true, protocol.PartReboot: true}

type runTarget struct {
	ID       string
	Hostname string
	Offline  bool
	Running  bool // run.now schon offen
}

type runConfirm struct {
	// Kind ist "run" (run.now mit Teilen) oder "defender" (Definitionen
	// aktualisieren); danach richten sich Text und Ziel der Bestätigung.
	Kind     string
	Parts    map[string]bool // vorgewählte Teile; nil heißt alle
	Targets  []runTarget
	Skipped  []string // gesperrt oder unbekannt
	Offline  int
	Running  int
	Back     string
	Lifetime string
}

// collectTargets liest die gewählten PCs und sortiert gesperrte aus. Running
// meldet einen schon offenen Auftrag mit dem Befehl cmd.
func (s *Server) collectTargets(r *http.Request, ids []string, cmd protocol.Name) (runConfirm, error) {
	d := runConfirm{Kind: "run", Lifetime: "2 Stunden"}
	if cmd == protocol.CmdDefenderUpdate {
		d.Kind, d.Lifetime = "defender", "1 Stunde"
	}
	f, err := s.loadFleet(r.Context())
	if err != nil {
		return d, err
	}
	byID := map[string]pcRow{}
	for _, p := range f.PCs {
		byID[p.ID] = p
	}
	seen := map[string]bool{}
	now := s.Now()
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		p, ok := byID[id]
		if !ok || p.Status != store.StatusActive {
			name := id
			if ok {
				name = p.Hostname + " (gesperrt)"
			}
			d.Skipped = append(d.Skipped, name)
			continue
		}
		running, err := s.Store.ActiveJob(r.Context(), id, cmd, now)
		if err != nil {
			return d, err
		}
		t := runTarget{ID: id, Hostname: p.Hostname, Offline: p.LastSeen.IsZero() || now.Sub(p.LastSeen) > offlineAfter, Running: running}
		if t.Offline {
			d.Offline++
		}
		if t.Running {
			d.Running++
		}
		d.Targets = append(d.Targets, t)
	}
	return d, nil
}

func (s *Server) renderRunConfirm(w http.ResponseWriter, r *http.Request, ids []string, backTo string) {
	s.renderBulkConfirm(w, r, ids, backTo, protocol.CmdRunNow, nil)
}

// renderBulkConfirm zeigt die Bestätigung mit Namen und Anzahl der PCs, bevor
// ein Auftrag cmd an sie geht. parts wählt bei run.now die Teile vor.
func (s *Server) renderBulkConfirm(w http.ResponseWriter, r *http.Request, ids []string, backTo string, cmd protocol.Name, parts map[string]bool) {
	if len(ids) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein PC markiert.")
		return
	}
	if len(ids) > 5000 {
		s.renderError(w, r, http.StatusBadRequest, "Zu viele PCs auf einmal.")
		return
	}
	d, err := s.collectTargets(r, ids, cmd)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Back, d.Parts = backTo, parts
	title := "Jetzt ausführen"
	if d.Kind == "defender" {
		title = "Defender aktualisieren"
	}
	nav := "pcs"
	if backTo == "/" {
		nav = "overview"
	}
	s.render(w, r, http.StatusOK, "run.html", page{Title: title, Nav: nav, Data: d})
}

// activeIDs liefert alle nicht gesperrten PCs, für die Knöpfe „auf allen
// PCs“ der Übersicht.
func (s *Server) activeIDs(r *http.Request) ([]string, error) {
	f, err := s.loadFleet(r.Context())
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, p := range f.PCs {
		if p.Status == store.StatusActive {
			ids = append(ids, p.ID)
		}
	}
	return ids, nil
}

// getWUAll: Windows Update auf allen PCs, als Lauf mit vorgewähltem Teil wu.
func (s *Server) getWUAll(w http.ResponseWriter, r *http.Request) {
	ids, err := s.activeIDs(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderBulkConfirm(w, r, ids, "/", protocol.CmdRunNow, map[string]bool{string(protocol.PartWU): true})
}

// getDefenderAll: Defender-Definitionen auf allen PCs aktualisieren (E20).
func (s *Server) getDefenderAll(w http.ResponseWriter, r *http.Request) {
	ids, err := s.activeIDs(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderBulkConfirm(w, r, ids, "/", protocol.CmdDefenderUpdate, nil)
}

// postDefenderStart legt nach der Bestätigung die Defender-Aufträge für die
// gezeigten PCs an; PCs mit offenem Defender-Auftrag werden übersprungen.
func (s *Server) postDefenderStart(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	ids := r.PostForm["id"]
	if len(ids) == 0 || len(ids) > 5000 {
		s.renderError(w, r, http.StatusBadRequest, "Kein PC markiert oder zu viele auf einmal.")
		return
	}
	d, err := s.collectTargets(r, ids, protocol.CmdDefenderUpdate)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	started, skipped := 0, 0
	for _, t := range d.Targets {
		if t.Running {
			skipped++
			continue
		}
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), t.ID, protocol.CmdDefenderUpdate, nil, defenderLifetime); err != nil {
			s.fail(w, r, err)
			return
		}
		started++
	}
	s.Log.Info("Defender aktualisieren", "von", actor(r).User, "pcs", started, "übersprungen", skipped)
	target := back(r.PostFormValue("zurueck"), "/")
	http.Redirect(w, r, withOK(target, fmt.Sprintf("defender-%d-%d", started, skipped)), http.StatusSeeOther)
}

// getRunConfirm: „Jetzt ausführen“ für einen PC.
func (s *Server) getRunConfirm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.renderRunConfirm(w, r, []string{id}, "/pcs/"+id)
}

// postRunConfirm: „Jetzt ausführen“ für die markierten PCs der Liste.
func (s *Server) postRunConfirm(w http.ResponseWriter, r *http.Request) {
	// Die Seite „Offene Updates“ wählt nur ihren Teil vor.
	var parts map[string]bool
	if p := protocol.Part(r.PostFormValue("vorwahl")); offeredParts[p] {
		parts = map[string]bool{string(p): true}
	}
	s.renderBulkConfirm(w, r, r.PostForm["id"], back(r.PostFormValue("zurueck"), "/pcs"), protocol.CmdRunNow, parts)
}

// postRunStart legt die Aufträge an, nach der Bestätigung.
func (s *Server) postRunStart(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	var parts []protocol.Part
	for _, p := range r.PostForm["teil"] {
		if !offeredParts[protocol.Part(p)] {
			s.renderError(w, r, http.StatusBadRequest, "Ungültige Auswahl: Teil „"+clipText(p, 40)+"“ gibt es hier nicht.")
			return
		}
		parts = append(parts, protocol.Part(p))
	}
	if len(parts) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein Teil gewählt.")
		return
	}
	d, err := s.collectTargets(r, r.PostForm["id"], protocol.CmdRunNow)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	started, skipped := 0, 0
	var last string
	for _, t := range d.Targets {
		if t.Running {
			skipped++
			continue
		}
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), t.ID, protocol.CmdRunNow, protocol.RunNowParams{Parts: parts}, runNowLifetime); err != nil {
			if errors.Is(err, protocol.ErrInvalidParams) {
				s.renderError(w, r, http.StatusBadRequest, "Ungültige Auswahl: "+err.Error())
				return
			}
			s.fail(w, r, err)
			return
		}
		started++
		last = t.ID
	}
	s.Log.Info("Jetzt ausführen", "von", actor(r).User, "pcs", started, "übersprungen", skipped, "teile", fmt.Sprint(parts))
	if started == 1 && len(d.Targets) == 1 {
		http.Redirect(w, r, "/pcs/"+last+"?ok=gestartet", http.StatusSeeOther)
		return
	}
	target := back(r.PostFormValue("zurueck"), "/pcs")
	http.Redirect(w, r, withOK(target, fmt.Sprintf("gestartet-%d-%d", started, skipped)), http.StatusSeeOther)
}

// postInventory fordert ein frisches Inventar an.
func (s *Server) postInventory(w http.ResponseWriter, r *http.Request) {
	s.requestOnce(w, r, protocol.CmdInventoryScan, inventoryLifetime, "inventar")
}

// postWindowsSearch lässt den PC sofort nach Windows-Updates suchen, ohne
// etwas zu installieren (E34).
func (s *Server) postWindowsSearch(w http.ResponseWriter, r *http.Request) {
	s.requestOnce(w, r, protocol.CmdWUScan, inventoryLifetime, "windows-suche")
}

// postDefender lässt den PC die Defender-Definitionen sofort aktualisieren (E20).
func (s *Server) postDefender(w http.ResponseWriter, r *http.Request) {
	s.requestOnce(w, r, protocol.CmdDefenderUpdate, defenderLifetime, "defender")
}

// requestOnce stellt einen Auftrag ohne Parameter für einen PC ein, sofern
// dort nicht schon einer offen ist, und kehrt mit der Meldung ok zur PC-Seite
// zurück.
func (s *Server) requestOnce(w http.ResponseWriter, r *http.Request, cmd protocol.Name, lifetime time.Duration, ok string) {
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
	running, err := s.Store.ActiveJob(r.Context(), id, cmd, s.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !running {
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), id, cmd, nil, lifetime); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok="+ok, http.StatusSeeOther)
}

// startedText macht aus "gestartet-<n>-<übersprungen>" oder
// "defender-<n>-<übersprungen>" eine Meldung.
func startedText(code string) string {
	var n, skipped int
	what, open := "Lauf", "ein Lauf"
	rest := strings.TrimPrefix(code, "gestartet-")
	if strings.HasPrefix(code, "defender-") {
		what, open, rest = "Defender-Update", "ein Defender-Update", strings.TrimPrefix(code, "defender-")
	}
	if _, err := fmt.Sscanf(rest, "%d-%d", &n, &skipped); err != nil {
		return ""
	}
	msg := fmt.Sprintf("%s auf %s gestartet.", what, plural(n, "PC", "PCs"))
	if skipped > 0 {
		msg += fmt.Sprintf(" %s übersprungen, weil dort schon %s offen ist.", plural(skipped, "PC", "PCs"), open)
	}
	return msg
}
