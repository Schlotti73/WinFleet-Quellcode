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
// Windows und Programmen. Gezählt wird wie in der Übersicht: ohne Ausnahmen.
// Was WinFleet nur auf Auswahl installiert (E48), steht im Block „Optional“.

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
	// Nur bei Windows-Updates: Row ist die Meldung des ersten PCs, Choosable
	// die Zahl der PCs, auf denen es sich auswählen lässt, Blocked der Grund,
	// wenn das auf keinem geht.
	Row       windowsRow
	Choosable int
	Blocked   string
}

type openSection struct {
	Updates  []openUpdate
	PCs      []openPC // betroffene PCs, für den Knopf
	Excluded int      // von Ausnahmen gesperrt, über alle PCs
	Stale    []openPC // ohne Suche in den letzten Tagen
}

type openUpdatesData struct {
	Windows, Programs openSection
	Optional          openSection // nur auf Auswahl (E48)
	CanChoose         bool
	Old               []openPC // offene Windows-Updates, aber Agent ohne Auswahl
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
	var windows, optional, programs openList
	var tooOld []openPC
	canChoose := false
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
					row, to := classifyWindows(a, u, pol, now), &windows
					if row.Extra {
						to = &optional
					}
					if row.Excluded {
						if !row.Extra {
							winExcl++
						}
						continue
					}
					x := to.add(u.ID, openUpdate{ID: u.ID, Title: u.Title, KBs: u.KBs, Row: row, Blocked: row.Blocked}, pc)
					if row.Choosable() {
						if x.Choosable == 0 {
							x.Row = row // mit UpdateID, für „Ausnehmen …“
						}
						x.Choosable++
						x.Blocked, canChoose = "", true
					} else if !row.Extra && (len(tooOld) == 0 || tooOld[len(tooOld)-1].ID != a.ID) {
						tooOld = append(tooOld, pc)
					}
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
	d := openUpdatesData{Windows: windows.section(), Optional: optional.section(), Programs: programs.section(), CanChoose: canChoose, Old: tooOld}
	slices.SortFunc(d.Old, byName)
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
