package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Windows-Updates auswählen und installieren (E48, A6). Angehakt wird auf der
// PC-Seite oder unter „Offene Updates“, danach folgt immer die Bestätigung
// mit den Updates je PC. Der Auftrag nennt jedem PC genau die Updates, die
// dort in der Bestätigung standen.

// windowsRow ist ein gefundenes Windows-Update auf einem PC.
type windowsRow struct {
	protocol.PendingUpdate
	Extra     bool   // installiert WinFleet nur auf Auswahl
	Label     string // Art, nur bei Extra
	Excluded  bool
	Exclusion string
	// Blocked nennt den Grund, warum es sich nicht auswählen lässt.
	Blocked string
}

// Choosable: Das Update lässt sich anhaken.
func (w windowsRow) Choosable() bool { return w.Blocked == "" }

// Facts beschreibt einen Treiber: Hersteller, Gerät, Datum und Größe. Die
// Titel der Hersteller sagen oft nicht, um welches Gerät es geht. Bei anderen
// Updates nennt Microsoft Obergrenzen weit über dem echten Download, dort
// steht keine Größe.
func (w windowsRow) Facts() string {
	if w.Kind != protocol.UpdateDriver {
		return ""
	}
	var parts []string
	for _, s := range []string{w.Maker, w.Model} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if t, err := time.Parse(time.DateOnly, w.Date); err == nil {
		parts = append(parts, "vom "+t.Format("02.01.2006"))
	}
	if w.Size > 0 {
		parts = append(parts, "bis "+size(w.Size))
	}
	return strings.Join(parts, " · ")
}

// excludeLink füllt das Formular der Ausnahmen aus.
type excludeLink struct{ Kind, Target string }

// Exclude nennt die KB-Nummer, wenn es eine gibt, sonst die UpdateID; nil,
// wenn der PC keine von beiden gemeldet hat.
func (w windowsRow) Exclude() *excludeLink {
	for _, kb := range w.KBs {
		if protocol.ValidKB(kb) {
			return &excludeLink{protocol.ExclusionKB, kb}
		}
	}
	if protocol.ValidUpdateID(w.UpdateID) {
		return &excludeLink{protocol.ExclusionUpdate, w.UpdateID}
	}
	return nil
}

// extraLabel benennt die Art eines Updates außerhalb des automatischen
// Umfangs. Agents vor 0.11.0 melden nur den Grund des Filters.
func extraLabel(u protocol.PendingUpdate) string {
	switch cmp.Or(u.Kind, u.Skipped) {
	case protocol.UpdateDriver:
		return "Treiber"
	case protocol.UpdateFeature, "feature_update":
		return "Funktionsupdate"
	case protocol.UpdateOptional:
		return "optional"
	case "user_input":
		return "braucht Eingabe"
	}
	if u.Category != "" {
		return "Sonstiges: " + u.Category
	}
	return "Sonstiges"
}

// classifyWindows ordnet ein gefundenes Update auf dem PC a ein.
func classifyWindows(a store.Agent, u protocol.PendingUpdate, pol protocol.Policy, now time.Time) windowsRow {
	w := windowsRow{PendingUpdate: u, Extra: u.Skipped != ""}
	if w.Extra {
		w.Label = extraLabel(u)
	}
	if ok, e := pol.ExcludedUpdate(u, now); ok {
		w.Excluded, w.Exclusion = true, e.Describe()
	}
	switch {
	case w.Excluded:
		w.Blocked = "Ausnahme " + w.Exclusion
	case u.NeedsUser() || u.Skipped == "user_input":
		w.Blocked = "kann eine Eingabe am PC verlangen; bitte dort installieren"
	case !knows(a, protocol.MinAgentUpdateChoice):
		w.Blocked = "auswählbar ab Agent " + protocol.MinAgentUpdateChoice
	case u.UpdateID == "":
		w.Blocked = "auswählbar nach der nächsten Suche dieses PCs"
	}
	return w
}

// windowsRows liefert die normalen Updates und die übrigen (Block
// „Optional“), jeweils ausgenommene zuletzt.
func windowsRows(a store.Agent, pol protocol.Policy, now time.Time) (normal, extra []windowsRow) {
	if a.Updates == nil {
		return nil, nil
	}
	for _, u := range a.Updates.Updates {
		if w := classifyWindows(a, u, pol, now); w.Extra {
			extra = append(extra, w)
		} else {
			normal = append(normal, w)
		}
	}
	rank := func(x windowsRow) int {
		if x.Excluded {
			return 1
		}
		return 0
	}
	for _, l := range [][]windowsRow{normal, extra} {
		slices.SortStableFunc(l, func(x, y windowsRow) int { return rank(x) - rank(y) })
	}
	return normal, extra
}

// backupFresh: Vor einem Funktionsupdate soll die letzte Sicherung nicht
// älter sein.
const backupFresh = 48 * time.Hour

// choicePC ist ein PC in der Bestätigung mit den Updates, die er bekommt.
type choicePC struct {
	runTarget
	Updates   []windowsRow
	Reboot    string // Neustart-Regel, ausgeschrieben
	Feature   bool
	Backup    string // letzte Sicherung, nur bei einem Funktionsupdate
	BackupOld bool
}

type choiceData struct {
	PCs      []choicePC
	Blocked  []string // was nicht geht, mit Grund
	Updates  int      // verschiedene Updates
	Offline  int
	Running  int
	Feature  int // PCs mit Funktionsupdate
	Drivers  bool
	Back     string
	Lifetime string
	Max      int
}

// Startable zählt die PCs, auf denen wirklich etwas startet.
func (d choiceData) Startable() int { return len(d.PCs) - d.Running }

// buildChoice stellt je PC zusammen, was er bekommt. pick wählt die Updates;
// only grenzt auf PCs ein (nil: alle nicht gesperrten).
func (s *Server) buildChoice(ctx context.Context, only map[string]bool, pick func(agentID string, u protocol.PendingUpdate) bool) (choiceData, error) {
	d := choiceData{Lifetime: "2 Stunden", Max: protocol.MaxChosenUpdates}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return d, err
	}
	pd, err := policy.Load(ctx, s.Store)
	if err != nil {
		return d, err
	}
	now := s.Now()
	distinct := map[string]bool{}
	for _, a := range agents {
		if (only != nil && !only[a.ID]) || a.Status != store.StatusActive || a.Updates == nil {
			continue
		}
		pol := pd.For(a, now).Policy
		pc := choicePC{runTarget: runTarget{ID: a.ID, Hostname: a.Hostname, Offline: a.LastSeen.IsZero() || now.Sub(a.LastSeen) > offlineAfter},
			Reboot: rebootLabels[pol.Reboot]}
		for _, u := range a.Updates.Updates {
			if !pick(a.ID, u) {
				continue
			}
			w := classifyWindows(a, u, pol, now)
			if !w.Choosable() {
				d.Blocked = append(d.Blocked, fmt.Sprintf("%s: %s (%s)", a.Hostname, u.Describe(), w.Blocked))
				continue
			}
			pc.Updates = append(pc.Updates, w)
			pc.Feature = pc.Feature || u.Kind == protocol.UpdateFeature
			d.Drivers = d.Drivers || u.Kind == protocol.UpdateDriver
			distinct[u.ID] = true
		}
		if len(pc.Updates) == 0 {
			continue
		}
		if pc.Running, err = s.Store.ActiveJob(ctx, a.ID, protocol.CmdRunNow, now); err != nil {
			return d, err
		}
		if pc.Offline {
			d.Offline++
		}
		if pc.Running {
			d.Running++
		}
		if pc.Feature {
			d.Feature++
		}
		d.PCs = append(d.PCs, pc)
	}
	d.Updates = len(distinct)
	slices.SortFunc(d.PCs, func(a, b choicePC) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname)), strings.Compare(a.ID, b.ID))
	})
	if d.Feature == 0 {
		return d, nil
	}
	_, done, err := s.Store.LatestBackupRuns(ctx)
	if err != nil {
		return d, err
	}
	for i := range d.PCs {
		if pc := &d.PCs[i]; pc.Feature {
			run, ok := done[pc.ID]
			if !ok {
				pc.Backup, pc.BackupOld = "noch keine Sicherung mit WinFleet", true
				continue
			}
			pc.Backup, pc.BackupOld = "letzte Sicherung "+ago(now, run.EndedAt), now.Sub(run.EndedAt) > backupFresh
		}
	}
	return d, nil
}

// maxChoiceIDs begrenzt die Eingaben der beiden Formulare.
const maxChoiceIDs = 20000

// postUpdateChoice zeigt die Bestätigung. „update“ nennt die KB-Nummer (oder
// Kurzkennung) einer Zeile unter „Offene Updates“ oder die volle UpdateID der
// PC-Seite; „id“ grenzt auf einen PC ein.
func (s *Server) postUpdateChoice(w http.ResponseWriter, r *http.Request) {
	want := map[string]bool{}
	for _, v := range r.PostForm["update"] {
		want[v] = true
	}
	if len(want) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein Update markiert.")
		return
	}
	var only map[string]bool
	if ids := r.PostForm["id"]; len(ids) > 0 {
		only = map[string]bool{}
		for _, id := range ids {
			only[id] = true
		}
	}
	d, err := s.buildChoice(r.Context(), only, func(_ string, u protocol.PendingUpdate) bool {
		return want[u.ID] || (u.UpdateID != "" && want[u.UpdateID])
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Back = back(r.PostFormValue("zurueck"), "/offene-updates")
	nav := "pcs"
	if strings.HasPrefix(d.Back, "/offene-updates") {
		nav = "open"
	}
	s.render(w, r, http.StatusOK, "wu_choice.html", page{Title: "Ausgewählte Updates installieren", Nav: nav, Data: d})
}

// postChoiceStart legt die Aufträge an. „wahl“ trägt je Zeile der Bestätigung
// PC und UpdateID, „id“ die angehakten PCs. Geprüft wird alles neu, denn seit
// der Bestätigung kann eine Ausnahme oder ein Lauf dazugekommen sein.
func (s *Server) postChoiceStart(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	pcs := map[string]bool{}
	for _, id := range r.PostForm["id"] {
		pcs[id] = true
	}
	if len(pcs) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein PC markiert.")
		return
	}
	if len(r.PostForm["wahl"]) > maxChoiceIDs {
		s.renderError(w, r, http.StatusBadRequest, "Zu viele Updates auf einmal.")
		return
	}
	want, asked := map[string]map[string]bool{}, 0
	for _, v := range r.PostForm["wahl"] {
		id, uid, ok := strings.Cut(v, " ")
		if !ok || !protocol.ValidUpdateID(uid) {
			s.renderError(w, r, http.StatusBadRequest, "Ungültige Auswahl.")
			return
		}
		if !pcs[id] || want[id][uid] {
			continue
		}
		if want[id] == nil {
			want[id] = map[string]bool{}
		}
		want[id][uid] = true
		asked++
	}
	d, err := s.buildChoice(r.Context(), pcs, func(id string, u protocol.PendingUpdate) bool { return want[id][u.UpdateID] })
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if d.Feature > 0 && r.PostFormValue("verstanden") != "1" {
		s.renderError(w, r, http.StatusBadRequest, "Ein Funktionsupdate braucht das Häkchen „Ich habe verstanden“.")
		return
	}
	for _, pc := range d.PCs {
		if len(pc.Updates) > protocol.MaxChosenUpdates {
			s.renderError(w, r, http.StatusBadRequest, fmt.Sprintf("%s: höchstens %d Updates auf einmal.", pc.Hostname, protocol.MaxChosenUpdates))
			return
		}
	}
	started, skipped, found := 0, 0, 0
	last := ""
	for _, pc := range d.PCs {
		found += len(pc.Updates)
		if pc.Running {
			skipped++
			continue
		}
		ids := make([]string, 0, len(pc.Updates))
		for _, u := range pc.Updates {
			ids = append(ids, u.UpdateID)
		}
		params := protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU, protocol.PartReboot}, Updates: ids}
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), pc.ID, protocol.CmdRunNow, params, runNowLifetime); err != nil {
			s.fail(w, r, err)
			return
		}
		started++
		last = pc.ID
	}
	s.Log.Info("Ausgewählte Updates installieren", "von", actor(r).User, "pcs", started, "übersprungen", skipped, "updates", found, "weggefallen", asked-found)
	target := back(r.PostFormValue("zurueck"), "/offene-updates")
	if started == 1 && len(pcs) == 1 {
		target = "/pcs/" + last
	}
	http.Redirect(w, r, withOK(target, fmt.Sprintf("auswahl-%d-%d-%d", started, skipped, asked-found)), http.StatusSeeOther)
}

// choiceFlash macht aus "auswahl-<PCs>-<übersprungen>-<weggefallen>" eine
// Meldung.
func choiceFlash(code string) string {
	var n, skipped, lost int
	if _, err := fmt.Sscanf(code, "auswahl-%d-%d-%d", &n, &skipped, &lost); err != nil {
		return ""
	}
	msg := "Es wurde nichts gestartet."
	if n > 0 {
		msg = "Installation auf " + plural(n, "PC", "PCs") + " gestartet. Die Updates werden zuerst heruntergeladen; das Ergebnis steht im Bericht des Laufs."
	}
	if skipped > 0 {
		msg += " " + plural(skipped, "PC", "PCs") + " übersprungen, weil dort schon ein Lauf offen ist."
	}
	if lost > 0 {
		msg += " " + plural(lost, "Update", "Updates") + " ausgelassen: inzwischen ausgenommen oder nicht mehr angeboten."
	}
	return msg
}
