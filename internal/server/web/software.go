package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Software (M7, E13, E17): Live-Suche über einen eingeschalteten Agent,
// Installation auf ausgewählte PCs oder eine Gruppe, Entfernen und
// Uninstall-Install mit eigener Bestätigung, Warteschlange mit 7 Tagen
// Ablauf und Freigabe je Paket für automatisches Uninstall-Install.

const (
	// softwareLifetime: Aufträge für ausgeschaltete PCs warten 7 Tage (E17).
	softwareLifetime = protocol.MaxCommandLifetime
	searchLifetime   = 5 * time.Minute
	// minSearchAgent: Ab dieser Agent-Version gibt es winget.search.
	minSearchAgent = "0.7.0"
)

// Aktionen auf der Paketseite.
type softwareAction struct {
	Key     string
	Command protocol.Name
	Verb    string // „installieren“
	Title   string // „Installation“
	Danger  bool   // eigene Bestätigung mit Eingabe der Paket-ID
}

var softwareActions = map[string]softwareAction{
	"install":   {"install", protocol.CmdWingetInstall, "installieren", "Installation", false},
	"uninstall": {"uninstall", protocol.CmdWingetUninstall, "entfernen", "Entfernen", true},
	"reinstall": {"reinstall", protocol.CmdWingetReinstall, "per Uninstall-Install neu installieren", "Uninstall-Install", true},
}

var commandLabel = map[protocol.Name]string{
	protocol.CmdWingetInstall: "Installieren", protocol.CmdWingetUninstall: "Entfernen",
	protocol.CmdWingetReinstall: "Uninstall-Install", protocol.CmdWingetUpgrade: "Upgrade",
}

// Übersicht

type alertRow struct {
	store.PackageAlert
	Text string
}

func alertText(a store.PackageAlert) string {
	if a.Kind == store.AlertInterrupted {
		return "Uninstall-Install wurde unterbrochen; das Programm kann fehlen."
	}
	return "Das Programm fehlt nach dem Auftrag."
}

type softwareData struct {
	Query    string
	Packages []store.PackageSummary
	More     bool
	Alerts   []alertRow
	Flags    []store.PackageFlag
	Open     int
	Searcher string // PC für die Suche, leer: keiner
}

func (s *Server) getSoftware(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := softwareData{Query: clipText(strings.TrimSpace(r.URL.Query().Get("q")), 100)}
	const limit = 300
	pkgs, err := s.Store.PackageSummaries(ctx, d.Query, limit+1)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(pkgs) > limit {
		pkgs, d.More = pkgs[:limit], true
	}
	d.Packages = pkgs
	alerts, err := s.Store.OpenAlerts(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, a := range alerts {
		d.Alerts = append(d.Alerts, alertRow{a, alertText(a)})
	}
	if d.Flags, err = s.Store.PackageFlags(ctx); err != nil {
		s.fail(w, r, err)
		return
	}
	d.Flags = slices.DeleteFunc(d.Flags, func(f store.PackageFlag) bool { return !f.ReinstallAuto })
	jobs, err := s.Store.SoftwareJobs(ctx, "", 500)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, j := range jobs {
		if isActive(j.Status) && s.Now().Before(j.Command.ExpiresAt) {
			d.Open++
		}
	}
	if f, err := s.loadFleet(ctx); err == nil {
		if p, ok := pickSearcher(f, s.Now()); ok {
			d.Searcher = p.Hostname
		}
	}
	s.render(w, r, http.StatusOK, "software.html", page{Title: "Software", Nav: "software", Message: flash(r), Data: d})
}

// Suche

// pickSearcher wählt den PC für eine Suche: aktiv, eingeschaltet, mit einem
// Agent, der suchen kann; ein freier vor einem beschäftigten, sonst der mit
// dem jüngsten Kontakt. Ein beschäftigter Agent sucht erst nach seinem
// laufenden Auftrag.
func pickSearcher(f fleet, now time.Time) (pcRow, bool) {
	min := version(minSearchAgent)
	var best pcRow
	found := false
	for _, p := range f.PCs {
		v := version(p.AgentVersion)
		if p.Status != store.StatusActive || p.LastSeen.IsZero() || now.Sub(p.LastSeen) > offlineAfter || v == nil || olderVersion(v, min) {
			continue
		}
		switch {
		case !found, best.Busy && !p.Busy, best.Busy == p.Busy && p.LastSeen.After(best.LastSeen):
			best, found = p, true
		}
	}
	return best, found
}

func (s *Server) postSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.PostFormValue("q"))
	if err := (protocol.SearchParams{Query: q}).Validate(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Suchbegriff ungültig: erlaubt sind bis zu 100 Buchstaben, Ziffern, Leerzeichen und . + _ - #.")
		return
	}
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	f, err := s.loadFleet(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p, ok := pickSearcher(f, s.Now())
	if !ok {
		s.renderError(w, r, http.StatusServiceUnavailable, "Kein PC ist eingeschaltet, der suchen kann (Agent ab "+minSearchAgent+"). Die Suche läuft immer über einen eingeschalteten PC.")
		return
	}
	id, err := s.Agents.Enqueue(r.Context(), actor(r), p.ID, protocol.CmdWingetSearch, protocol.SearchParams{Query: q}, searchLifetime)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/software/suche/"+id, http.StatusSeeOther)
}

type searchView struct {
	Query    string
	PC       string
	PCID     string
	Waiting  bool
	Busy     bool
	Failed   string
	Hits     []searchRow
	Trunc    bool
	JobID    string
	Searched time.Time
}

type searchRow struct {
	protocol.SearchHit
	PCs int
}

// searchHits liest die Treffer einer Suche; ok=false, wenn es keine
// fertige Suche ist.
func searchHits(j store.Job) (protocol.SearchData, bool) {
	var d protocol.SearchData
	if j.Command.Name != protocol.CmdWingetSearch || j.Status != "done" || json.Unmarshal([]byte(j.Result), &d) != nil {
		return d, false
	}
	// Die Treffer kommen vom PC: nur zulässige IDs, Texte begrenzt.
	d.Hits = slices.DeleteFunc(d.Hits, func(h protocol.SearchHit) bool { return !protocol.ValidPackageID(h.ID) })
	for i := range d.Hits {
		d.Hits[i].Name, d.Hits[i].Version = clipText(protocol.CleanField(d.Hits[i].Name), 200), clipText(protocol.CleanField(d.Hits[i].Version), 64)
	}
	if len(d.Hits) > protocol.MaxSearchHits {
		d.Hits = d.Hits[:protocol.MaxSearchHits]
	}
	return d, true
}

func (s *Server) getSearch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	j, err := s.Store.GetJob(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && j.Command.Name != protocol.CmdWingetSearch) {
		s.renderError(w, r, http.StatusNotFound, "Diese Suche gibt es nicht (mehr).")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	var sp protocol.SearchParams
	_ = json.Unmarshal(j.Command.Params, &sp)
	v := searchView{Query: sp.Query, PCID: j.AgentID, JobID: j.Command.ID, Searched: j.FinishedAt}
	if a, err := s.Store.GetAgent(ctx, j.AgentID); err == nil {
		v.PC = a.Hostname
		v.Busy = a.Busy
	}
	switch {
	case j.Status == "done":
		d, ok := searchHits(j)
		if !ok {
			v.Failed = "Das Ergebnis ist unlesbar."
			break
		}
		v.Trunc = d.Truncated
		counts := map[string]int{}
		if sum, err := s.Store.PackageSummaries(ctx, "", 100000); err == nil {
			for _, p := range sum {
				counts[strings.ToLower(p.ID)] = p.PCs
			}
		}
		for _, h := range d.Hits {
			v.Hits = append(v.Hits, searchRow{h, counts[strings.ToLower(h.ID)]})
		}
	case isActive(j.Status) && s.Now().Before(j.Command.ExpiresAt):
		v.Waiting = true
	case j.Status == "failed" || j.Status == "rejected":
		v.Failed = "Die Suche ist gescheitert: " + j.Error
		if j.Detail != "" {
			v.Failed += " (" + clipText(j.Detail, 300) + ")"
		}
	default:
		v.Failed = "Der PC hat die Suche nicht rechtzeitig beantwortet. Bitte erneut suchen."
	}
	s.render(w, r, http.StatusOK, "software_search.html", page{Title: "Suche", Nav: "software", Data: v})
}

// Paketseite

type packagePC struct {
	pcRow
	Install  *store.PackageInstall
	OpenJobs []string
}

type packageData struct {
	ID        string
	Name      string
	Version   string // aus der Suche
	Search    string // Such-Auftrag für den Rücksprung
	PCs       []packagePC
	Installed int
	Groups    []store.Group
	Flag      store.PackageFlag
	Jobs      []softwareJobRow
	Alerts    []alertRow
	Excluded  []string // Ausnahmen, die das Paket nennen
}

func (s *Server) getPackage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if !protocol.ValidPackageID(id) {
		s.renderError(w, r, http.StatusNotFound, "Das ist keine gültige Paket-ID.")
		return
	}
	d := packageData{ID: id}
	installs, err := s.Store.PackageInstalls(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	byAgent := map[string]*store.PackageInstall{}
	for i := range installs {
		in := &installs[i]
		if _, dup := byAgent[in.AgentID]; !dup {
			byAgent[in.AgentID] = in
		}
		if d.Name == "" && in.Name != "" {
			d.Name, d.ID = in.Name, in.PackageID
		}
	}
	// Name und Version aus der Suche, falls das Paket noch nirgends ist.
	if sj := r.URL.Query().Get("suche"); sj != "" && protocol.ValidCommandID(sj) {
		if j, err := s.Store.GetJob(ctx, sj); err == nil {
			if sd, ok := searchHits(j); ok {
				d.Search = sj
				for _, h := range sd.Hits {
					if strings.EqualFold(h.ID, id) {
						d.ID, d.Version = h.ID, h.Version
						if d.Name == "" {
							d.Name = h.Name
						}
					}
				}
			}
		}
	}
	f, err := s.loadFleet(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Groups = f.Groups
	jobs, err := s.Store.SoftwareJobs(ctx, id, 50)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	open := map[string][]string{}
	for _, j := range jobs {
		if isActive(j.Status) && s.Now().Before(j.Command.ExpiresAt) {
			open[j.AgentID] = append(open[j.AgentID], commandLabel[j.Command.Name])
		}
		d.Jobs = append(d.Jobs, s.jobRow(j))
	}
	for _, p := range f.PCs {
		if p.Status != store.StatusActive {
			continue
		}
		pp := packagePC{pcRow: p, Install: byAgent[p.ID], OpenJobs: open[p.ID]}
		if pp.Install != nil {
			d.Installed++
		}
		d.PCs = append(d.PCs, pp)
	}
	// Installierte zuerst, dann nach Name.
	slices.SortStableFunc(d.PCs, func(a, b packagePC) int {
		if (a.Install != nil) != (b.Install != nil) {
			if a.Install != nil {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname))
	})
	if flags, err := s.Store.PackageFlags(ctx); err == nil {
		for _, fl := range flags {
			if strings.EqualFold(fl.PackageID, id) {
				d.Flag = fl
			}
		}
	}
	if alerts, err := s.Store.OpenAlerts(ctx); err == nil {
		for _, a := range alerts {
			if strings.EqualFold(a.PackageID, id) {
				d.Alerts = append(d.Alerts, alertRow{a, alertText(a)})
			}
		}
	}
	if rules, err := s.Store.ExclusionRules(ctx); err == nil {
		for _, rule := range rules {
			if rule.Kind == protocol.ExclusionPackage && strings.EqualFold(rule.Target, id) && rule.Action == "exclude" &&
				(rule.Until.IsZero() || s.Now().Before(rule.Until)) {
				d.Excluded = append(d.Excluded, scopeLabel(rule.Scope))
			}
		}
	}
	title := d.Name
	if title == "" {
		title = d.ID
	}
	s.render(w, r, http.StatusOK, "software_package.html", page{Title: title, Nav: "software", Message: flash(r), Data: d})
}

func scopeLabel(scope string) string {
	switch scope {
	case store.ScopeGroup:
		return "eine Gruppe"
	case store.ScopePC:
		return "einzelne PCs"
	}
	return "global"
}

func (s *Server) postReinstallFlag(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !protocol.ValidPackageID(id) {
		s.renderError(w, r, http.StatusBadRequest, "Das ist keine gültige Paket-ID.")
		return
	}
	on := r.PostFormValue("auto") == "1"
	if err := s.Store.SetReinstallAuto(r.Context(), actor(r), id, on, r.PostFormValue("notiz"), s.Now()); err != nil {
		if errors.Is(err, protocol.ErrInvalidParams) {
			s.renderError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}
	if s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	code := "freigabe-aus"
	if on {
		code = "freigabe-an"
	}
	http.Redirect(w, r, "/software/paket/"+url.PathEscape(id)+"?ok="+code, http.StatusSeeOther)
}

// Aufträge anlegen

type swTarget struct {
	ID       string
	Hostname string
	Offline  bool
	Version  string
}

type swConfirm struct {
	Action   softwareAction
	Package  string
	Name     string
	Targets  []swTarget
	Skipped  []string
	Offline  int
	Group    int64
	Back     string
	Lifetime string
}

// softwareTargets ermittelt die Ziele aus Auswahl und Gruppe. Entfernen und
// Uninstall-Install gibt es nur, wo das Inventar das Paket aus winget
// zeigt; installiert wird nur, wo es fehlt.
func (s *Server) softwareTargets(r *http.Request) (swConfirm, error) {
	ctx := r.Context()
	d := swConfirm{Lifetime: "7 Tage"}
	act, ok := softwareActions[r.PostFormValue("aktion")]
	if !ok {
		return d, fmt.Errorf("%w: Aktion", protocol.ErrInvalidParams)
	}
	d.Action = act
	d.Package = r.PostFormValue("paket")
	if !protocol.ValidPackageID(d.Package) {
		return d, fmt.Errorf("%w: Paket-ID", protocol.ErrInvalidParams)
	}
	d.Name = clipText(protocol.CleanField(r.PostFormValue("name")), 200)
	d.Back = "/software/paket/" + url.PathEscape(d.Package)
	f, err := s.loadFleet(ctx)
	if err != nil {
		return d, err
	}
	installs, err := s.Store.PackageInstalls(ctx, d.Package)
	if err != nil {
		return d, err
	}
	have := map[string]store.PackageInstall{}
	for _, in := range installs {
		have[in.AgentID] = in
		if in.Name != "" {
			d.Name = in.Name
		}
	}
	chosen := map[string]bool{}
	for _, id := range r.PostForm["id"] {
		chosen[id] = true
	}
	if g, err := strconv.ParseInt(r.PostFormValue("gruppe"), 10, 64); err == nil && g > 0 {
		d.Group = g
		for _, p := range f.PCs {
			if p.GroupID == g {
				chosen[p.ID] = true
			}
		}
	}
	if len(chosen) > 5000 {
		return d, fmt.Errorf("%w: zu viele PCs", protocol.ErrInvalidParams)
	}
	now := s.Now()
	for _, p := range f.PCs {
		if !chosen[p.ID] {
			continue
		}
		delete(chosen, p.ID)
		in, installed := have[p.ID]
		switch {
		case p.Status != store.StatusActive:
			d.Skipped = append(d.Skipped, p.Hostname+" (gesperrt)")
			continue
		case act.Key == "install" && installed:
			d.Skipped = append(d.Skipped, p.Hostname+" (laut Inventar schon installiert)")
			continue
		case act.Key != "install" && !installed:
			d.Skipped = append(d.Skipped, p.Hostname+" (laut Inventar nicht installiert)")
			continue
		case act.Key != "install" && in.Source != protocol.SourceWinget:
			d.Skipped = append(d.Skipped, p.Hostname+" (nicht aus winget)")
			continue
		}
		open, err := s.Store.OpenPackageJob(ctx, p.ID, act.Command, d.Package, now)
		if err != nil {
			return d, err
		}
		if open {
			d.Skipped = append(d.Skipped, p.Hostname+" (gleicher Auftrag schon offen)")
			continue
		}
		t := swTarget{ID: p.ID, Hostname: p.Hostname, Offline: p.LastSeen.IsZero() || now.Sub(p.LastSeen) > offlineAfter, Version: in.InstalledVersion}
		if t.Offline {
			d.Offline++
		}
		d.Targets = append(d.Targets, t)
	}
	for id := range chosen {
		d.Skipped = append(d.Skipped, clipText(id, 40)+" (unbekannt)")
	}
	slices.Sort(d.Skipped)
	return d, nil
}

func (s *Server) postSoftwareConfirm(w http.ResponseWriter, r *http.Request) {
	d, err := s.softwareTargets(r)
	if errors.Is(err, protocol.ErrInvalidParams) {
		s.renderError(w, r, http.StatusBadRequest, "Ungültige Auswahl: "+err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "software_confirm.html", page{Title: d.Action.Title, Nav: "software", Data: d})
}

func (s *Server) postSoftwareStart(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	d, err := s.softwareTargets(r)
	if errors.Is(err, protocol.ErrInvalidParams) {
		s.renderError(w, r, http.StatusBadRequest, "Ungültige Auswahl: "+err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	// Die Bestätigung gilt für genau diese Zahl von PCs. Hat sich die
	// Auswahl inzwischen geändert (Inventar, Sperre, offener Auftrag), muss
	// neu bestätigt werden.
	if r.PostFormValue("anzahl") != strconv.Itoa(len(d.Targets)) || len(d.Targets) == 0 {
		s.render(w, r, http.StatusConflict, "software_confirm.html", page{Title: d.Action.Title, Nav: "software",
			Error: "Die Zahl der betroffenen PCs hat sich geändert. Bitte die Auswahl erneut prüfen und bestätigen.", Data: d})
		return
	}
	if d.Action.Danger && r.PostFormValue("bestaetigung") != d.Package {
		s.render(w, r, http.StatusBadRequest, "software_confirm.html", page{Title: d.Action.Title, Nav: "software",
			Error: "Zur Bestätigung genau die Paket-ID eingeben.", Data: d})
		return
	}
	n := 0
	for _, t := range d.Targets {
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), t.ID, d.Action.Command, protocol.PackageParams{ID: d.Package}, softwareLifetime); err != nil {
			if errors.Is(err, store.ErrAgentInactive) {
				continue
			}
			s.fail(w, r, err)
			return
		}
		n++
	}
	s.Log.Info("Software-Auftrag", "von", actor(r).User, "aktion", d.Action.Key, "paket", d.Package, "pcs", n)
	http.Redirect(w, r, fmt.Sprintf("/software/paket/%s?ok=auftrag-%d", url.PathEscape(d.Package), n), http.StatusSeeOther)
}

// Warteschlange

type softwareJobRow struct {
	store.SoftwareJob
	Label      string
	StatusText string
	Tone       string
	Outcome    string
	OutTone    string
	Note       string
	Expires    string
	Cancelable bool
	Critical   bool
}

func (s *Server) jobRow(j store.SoftwareJob) softwareJobRow {
	row := softwareJobRow{SoftwareJob: j, Label: commandLabel[j.Command.Name], StatusText: jobState(j.Status), Tone: jobTone(j.Status)}
	now := s.Now()
	if isActive(j.Status) && !now.Before(j.Command.ExpiresAt) {
		row.StatusText, row.Tone = "verfallen", "t-off"
	}
	if isActive(j.Status) && now.Before(j.Command.ExpiresAt) {
		row.Expires = "verfällt " + j.Command.ExpiresAt.Local().Format("02.01. 15:04")
	}
	row.Cancelable = j.Status == "pending" && now.Before(j.Command.ExpiresAt)
	var d protocol.UpgradeData
	if j.Result != "" && json.Unmarshal([]byte(j.Result), &d) == nil && d.Package.Outcome != "" {
		row.Outcome, row.OutTone = outcome(d.Package.Outcome)
		row.Note = itemNote(store.RunItem{PackageResult: d.Package})
		row.Critical = d.Package.Missing()
	} else if j.Detail != "" {
		row.Note = j.Detail
	}
	return row
}

type softwareJobsData struct {
	Rows []softwareJobRow
	Open bool
}

func (s *Server) getSoftwareJobs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if _, err := s.Store.ExpireJobs(ctx, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	jobs, err := s.Store.SoftwareJobs(ctx, "", 300)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := softwareJobsData{Open: r.URL.Query().Get("offen") == "1"}
	for _, j := range jobs {
		if d.Open && !isActive(j.Status) {
			continue
		}
		d.Rows = append(d.Rows, s.jobRow(j))
	}
	s.render(w, r, http.StatusOK, "software_jobs.html", page{Title: "Software-Aufträge", Nav: "software", Message: flash(r), Data: d})
}

func (s *Server) postCancelJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, err := s.Store.GetJob(r.Context(), id)
	if err == nil && !slices.Contains(store.SoftwareCommands, j.Command.Name) {
		err = store.ErrNotFound
	}
	if err == nil {
		err = s.Store.CancelJob(r.Context(), actor(r), id, s.Now())
	}
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusConflict, "Der Auftrag lässt sich nicht mehr abbrechen: Der PC hat ihn schon abgeholt, oder er ist beendet.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, withOK(back(r.PostFormValue("zurueck"), "/software/auftraege"), "abgebrochen"), http.StatusSeeOther)
}

func (s *Server) postResolveAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		err = store.ErrNotFound
	} else {
		err = s.Store.ResolveAlert(r.Context(), actor(r), id, s.Now())
	}
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Hinweis gibt es nicht oder er ist schon erledigt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, withOK(back(r.PostFormValue("zurueck"), "/software"), "hinweis"), http.StatusSeeOther)
}

// softwareFlash übersetzt die Bestätigungen der Software-Seiten.
func softwareFlash(code string) string {
	switch code {
	case "freigabe-an":
		return "Automatisches Uninstall-Install freigegeben. Die PCs übernehmen das bei ihrer nächsten Verbindung."
	case "freigabe-aus":
		return "Freigabe aufgehoben. Uninstall-Install gibt es für dieses Paket jetzt nur per Klick."
	case "abgebrochen":
		return "Auftrag abgebrochen."
	case "hinweis":
		return "Hinweis als erledigt markiert."
	}
	var n int
	if _, err := fmt.Sscanf(code, "auftrag-%d", &n); err == nil {
		return fmt.Sprintf("Auftrag für %s angelegt. Ausgeschaltete PCs holen ihn innerhalb von 7 Tagen ab, danach verfällt er.", plural(n, "PC", "PCs"))
	}
	return ""
}
