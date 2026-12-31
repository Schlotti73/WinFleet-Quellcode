package web

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seite „Offene Updates“ (E36): je Update die betroffenen PCs, getrennt nach
// Windows und Programmen. Gezählt wird wie in der Übersicht: ohne Ausnahmen
// und ohne das, was WinFleet nie installiert.

type openPC struct {
	ID, Name string
	Version  string // installierte Version, nur bei Programmen
}

type openUpdate struct {
	ID       string // KB-Nummer, Update-ID oder Paket-ID
	Title    string
	KBs      []string
	Versions []string // verfügbare Versionen, nur bei Programmen
	PCs      []openPC
}

type openSection struct {
	Updates  []openUpdate
	PCs      []openPC // betroffene PCs, für den Knopf
	Excluded int      // von Ausnahmen gesperrt, über alle PCs
	Stale    []openPC // ohne Suche in den letzten Tagen
}

type openUpdatesData struct {
	Windows, Programs openSection
	Busy              bool // ein Lauf auf mehreren PCs ist unterwegs
}

// openList sammelt Updates nach Schlüssel.
type openList struct {
	byKey map[string]*openUpdate
	pcs   map[string]openPC
}

func (l *openList) add(key string, u openUpdate, pc openPC) *openUpdate {
	if l.byKey == nil {
		l.byKey, l.pcs = map[string]*openUpdate{}, map[string]openPC{}
	}
	x := l.byKey[key]
	if x == nil {
		x = &u
		l.byKey[key] = x
	}
	if !slices.ContainsFunc(x.PCs, func(p openPC) bool { return p.ID == pc.ID }) {
		x.PCs = append(x.PCs, pc)
	}
	l.pcs[pc.ID] = openPC{ID: pc.ID, Name: pc.Name}
	return x
}

func byName(a, b openPC) int {
	return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
}

// section sortiert: was die meisten PCs betrifft zuerst.
func (l *openList) section() openSection {
	var s openSection
	for _, u := range l.byKey {
		slices.SortFunc(u.PCs, byName)
		s.Updates = append(s.Updates, *u)
	}
	slices.SortFunc(s.Updates, func(a, b openUpdate) int {
		return cmp.Or(len(b.PCs)-len(a.PCs), strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), strings.Compare(a.ID, b.ID))
	})
	for _, p := range l.pcs {
		s.PCs = append(s.PCs, p)
	}
	slices.SortFunc(s.PCs, byName)
	return s
}

func buildOpenUpdates(agents []store.Agent, packages []store.OpenPackage, pd policy.Data, now time.Time) openUpdatesData {
	var windows, programs openList
	var winExcl, progExcl int
	var winStale, progStale []openPC
	perAgent := map[string][]store.OpenPackage{}
	for _, p := range packages {
		perAgent[p.AgentID] = append(perAgent[p.AgentID], p)
	}
	old := func(t time.Time) bool { return t.IsZero() || now.Sub(t) > searchStale }
	for _, a := range agents {
		if a.Status != store.StatusActive {
			continue
		}
		pc := openPC{ID: a.ID, Name: a.Hostname}
		pol := pd.For(a, now).Policy
		var checked time.Time
		if a.Updates != nil {
			checked = a.Updates.CheckedAt
			if !checked.IsZero() {
				for _, u := range a.Updates.Updates {
					if u.Skipped != "" {
						continue
					}
					if ok, _ := pol.ExcludedUpdate(u, now); ok {
						winExcl++
						continue
					}
					windows.add(u.ID, openUpdate{ID: u.ID, Title: u.Title, KBs: u.KBs}, pc)
				}
			}
		}
		if old(checked) {
			winStale = append(winStale, pc)
		}
		for _, p := range perAgent[a.ID] {
			if ok, _ := pol.Excluded(protocol.ExclusionPackage, p.PackageID, now); ok {
				progExcl++
				continue
			}
			with := pc
			with.Version = p.Installed
			u := programs.add(strings.ToLower(p.PackageID), openUpdate{ID: p.PackageID, Title: cmp.Or(p.Name, p.PackageID)}, with)
			if p.Available != "" && !slices.Contains(u.Versions, p.Available) {
				u.Versions = append(u.Versions, p.Available)
			}
		}
		if old(a.InventoryAt) {
			progStale = append(progStale, pc)
		}
	}
	d := openUpdatesData{Windows: windows.section(), Programs: programs.section()}
	d.Windows.Excluded, d.Windows.Stale = winExcl, winStale
	d.Programs.Excluded, d.Programs.Stale = progExcl, progStale
	return d
}

func (s *Server) getOpenUpdates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	packages, err := s.Store.OpenPackages(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pd, err := policy.Load(ctx, s.Store)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	runs, err := s.loadBatches(ctx, fleet{}, []protocol.Name{protocol.CmdRunNow})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	active := 0
	for _, a := range agents {
		if a.Status == store.StatusActive {
			active++
		}
	}
	d := buildOpenUpdates(agents, packages, pd, s.Now())
	d.Busy = fleetBusy(runs, protocol.CmdRunNow, active)
	s.render(w, r, http.StatusOK, "open_updates.html", page{Title: "Offene Updates", Nav: "open", Message: flash(r), Data: d})
}
