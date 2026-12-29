package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Größe und Entfernen nicht verwalteter Programme im Inventar eines PCs
// (E39, E40).

// removalText erklärt, warum sich ein Programm nur am PC entfernen lässt.
var removalText = map[string]string{
	protocol.RemovalNoQuiet:  "kein stiller Deinstaller",
	protocol.RemovalMSIX:     "MSIX-Paket",
	protocol.RemovalUser:     "nur für einen Nutzer installiert",
	protocol.RemovalNoRemove: "vom Hersteller gesperrt",
	protocol.RemovalSystem:   "Systemkomponente",
	protocol.RemovalAgent:    "WinFleet selbst",
	protocol.RemovalUnsafe:   "Deinstaller nicht vor Änderungen durch Nutzer geschützt",
	protocol.RemovalBadID:    "Kennung in der Registry nicht verwendbar",
}

// softwareState ergänzt die Zeilen des Inventars um das, was der PC gerade
// tun kann und tut.
func (s *Server) softwareState(ctx context.Context, d *pcData) error {
	can := d.PC.Status == store.StatusActive && knows(d.PC.Agent, protocol.MinAgentSoftware)
	pending, err := s.Store.PendingRemovals(ctx, d.PC.ID, s.Now())
	if err != nil {
		return err
	}
	missing := false
	for _, p := range d.Inventory.Packages {
		missing = missing || p.Size == 0
	}
	for i := range d.Packages {
		p := &d.Packages[i]
		if p.Source == protocol.SourceWinget {
			continue
		}
		p.Removing = pending[p.ID]
		if p.Removal == protocol.RemovalOK {
			if can && !p.Removing {
				p.RemoveHref = removeHref(d.PC.ID, p.ID)
			}
		} else {
			p.OnlyLocal = removalText[p.Removal]
		}
	}
	d.CanMeasure = can && missing
	if d.CanMeasure {
		d.Measuring, err = s.Store.ActiveJob(ctx, d.PC.ID, protocol.CmdInventoryMeasure, s.Now())
	}
	return err
}

func removeHref(agentID, entry string) string {
	return "/pcs/" + agentID + "/entfernen?" + url.Values{"eintrag": {entry}}.Encode()
}

// postMeasure lässt den PC die Programme ohne Größenangabe messen (E39).
func (s *Server) postMeasure(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if err == nil && a.Status == store.StatusActive && !knows(a, protocol.MinAgentSoftware) {
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Größen messen geht erst ab Agent %s; auf diesem PC läuft %s.", protocol.MinAgentSoftware, a.AgentVersion))
		return
	}
	s.requestOnce(w, r, protocol.CmdInventoryMeasure, inventoryLifetime, "messen")
}

// Hinweise der Rückfrage nach dem Namen des Programms. Sie sind nur eine
// Hilfe für den Admin; gesperrt wird damit nichts.
var removalWarnings = []struct {
	name *regexp.Regexp
	text string
}{
	{regexp.MustCompile(`(?i)\btreiber|(grafik|drucker|audio|sound|geräte|netzwerk)treiber|driver|chipsatz|chipset|firmware|nvidia|realtek|\bamd software|\bintel\(r\)`),
		"Das sieht nach einem Treiber aus. Ohne ihn kann Hardware ausfallen, im schlimmsten Fall Netzwerk oder Anzeige."},
	{regexp.MustCompile(`(?i)redistributable|runtime|laufzeit|visual c\+\+|vcredist|\.net\b|\bjava\b|\bjre\b|\bjdk\b|openjdk|webview2|directx|app sdk`),
		"Das sieht nach einer Laufzeitbibliothek aus. Andere Programme können sie brauchen und starten danach nicht mehr."},
	{regexp.MustCompile(`(?i)anti-?virus|virenschutz|anti-?malware|anti-?spyware|endpoint|internet security|total security|defender|kaspersky|\bavast|\bavira|\bavg\b|bitdefender|\beset\b|norton|mcafee|trellix|sophos|trend micro|malwarebytes|\bg ?data\b|f-secure|withsecure|\bpanda\b|crowdstrike|sentinelone|cylance`),
		"Das sieht nach einem Virenschutz aus. Danach ist der PC ohne ihn; prüfen Sie, ob Defender übernimmt. Viele dieser Programme lassen sich nur mit einem Kennwort oder am PC entfernen."},
}

// removeWarnings liefert die Warnungen für ein Programm auf einem PC.
func removeWarnings(name string, loggedOn int) []string {
	var out []string
	for _, w := range removalWarnings {
		if w.name.MatchString(name) {
			out = append(out, w.text)
		}
	}
	if loggedOn > 0 {
		out = append(out, "An diesem PC ist jemand angemeldet. Der Deinstaller kann das Programm ohne Rückfrage schließen; nicht Gespeichertes geht dann verloren.")
	}
	return out
}

// oneLine fasst Leerraum zusammen, wie es der Browser bei der Anzeige tut.
func oneLine(v string) string { return strings.Join(strings.Fields(v), " ") }

// removable liefert das Programm aus der Adresse und seine Rückfrage. Ob es
// sich wirklich entfernen lässt, prüft der Agent vor dem Start noch einmal.
func (s *Server) removable(w http.ResponseWriter, r *http.Request) (store.Agent, protocol.InventoryPackage, confirmData, bool) {
	var none protocol.InventoryPackage
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && a.Status != store.StatusActive) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
		return a, none, confirmData{}, false
	} else if err != nil {
		s.fail(w, r, err)
		return a, none, confirmData{}, false
	}
	if !knows(a, protocol.MinAgentSoftware) {
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Entfernen geht erst ab Agent %s; auf diesem PC läuft %s.", protocol.MinAgentSoftware, a.AgentVersion))
		return a, none, confirmData{}, false
	}
	inv, err := s.Store.Inventory(r.Context(), a.ID)
	if err != nil {
		s.fail(w, r, err)
		return a, none, confirmData{}, false
	}
	entry := r.URL.Query().Get("eintrag")
	for _, p := range inv.Packages {
		if p.ID != entry || p.Source == protocol.SourceWinget {
			continue
		}
		if p.Removal != protocol.RemovalOK {
			why := removalText[p.Removal]
			if why == "" {
				why = "der PC hat noch nicht gemeldet, ob es geht"
			}
			s.renderError(w, r, http.StatusConflict, "Dieses Programm lässt sich nur am PC entfernen: "+why+".")
			return a, none, confirmData{}, false
		}
		name := oneLine(p.Name)
		if name == "" {
			name = p.ID
		}
		d := confirmData{
			Heading: "Programm auf 1 PC entfernen?",
			Text: "WinFleet startet den eigenen Deinstaller des Programms ohne Rückfragen am PC, ein Versuch mit höchstens 30 Minuten. " +
				"Einstellungen, Daten und Lizenzen des Programms können dabei verloren gehen, und WinFleet kann es nicht wieder installieren. " +
				"Der PC startet nicht von selbst neu. Ist er aus, wartet der Auftrag bis zu 7 Tage.",
			Targets:  []string{fmt.Sprintf("%s: %s, Version %s", a.Hostname, name, cmp.Or(p.InstalledVersion, "unbekannt"))},
			Warnings: removeWarnings(p.Name, a.LoggedOnUsers),
			Type:     name, TypeLabel: "den Namen des Programms",
			Action: removeHref(a.ID, p.ID), Button: "Programm entfernen", Cancel: "/pcs/" + a.ID + "#inv", Danger: true,
		}
		return a, p, d, true
	}
	s.renderError(w, r, http.StatusNotFound, "Dieses Programm steht nicht mehr im Inventar des PCs.")
	return a, none, confirmData{}, false
}

func (s *Server) getSoftwareRemove(w http.ResponseWriter, r *http.Request) {
	if _, _, d, ok := s.removable(w, r); ok {
		s.render(w, r, http.StatusOK, "confirm.html", page{Title: "Programm entfernen", Nav: "pcs", Data: d})
	}
}

func (s *Server) postSoftwareRemove(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, p, d, ok := s.removable(w, r)
	if !ok {
		return
	}
	if oneLine(r.PostFormValue("bestaetigung")) != d.Type {
		s.render(w, r, http.StatusBadRequest, "confirm.html", page{Title: "Programm entfernen", Nav: "pcs",
			Error: "Zur Bestätigung genau den Namen des Programms eingeben.", Data: d})
		return
	}
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	pending, err := s.Store.PendingRemovals(ctx, a.ID, s.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !pending[p.ID] {
		id, err := s.Agents.Enqueue(ctx, actor(r), a.ID, protocol.CmdSoftwareRemove, protocol.SoftwareRemoveParams{Entry: p.ID}, softwareLifetime)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		// Im Eintrag job.create steht nur die Kennung, bei MSI eine GUID.
		detail := strings.TrimSpace(fmt.Sprintf("%s %s", d.Type, p.InstalledVersion)) + ", Auftrag " + id
		if err := s.Store.Record(ctx, actor(r), "software.remove", a.ID, detail, s.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/pcs/"+a.ID+"?ok=programm-entfernen", http.StatusSeeOther)
}
