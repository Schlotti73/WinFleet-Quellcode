package backuprepo

import (
	"context"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Vorschau neuer Ausschlüsse (B4): Was eine Regel träfe, steht noch im
// Manifest des letzten Stands. Gezählt wird mit dem Matcher des Agents,
// damit die Vorschau genau so entscheidet wie der nächste Lauf.

// RuleCount ist, was eine Regel in einem Stand träfe.
type RuleCount struct {
	Files int
	Bytes int64
}

// PreviewHit ist ein Treffer: ein Ordner mit allem darunter oder eine Datei.
type PreviewHit struct {
	Path string
	Rule int // Index in den Regeln
	Dir  bool
	RuleCount
}

// Preview ist das Ergebnis für einen Stand.
type Preview struct {
	Rules []RuleCount  // in der Reihenfolge der Regeln
	Top   []PreviewHit // die größten Treffer, absteigend
}

// Ordner unter \Users, die keine Profile von Nutzern sind. Der Agent liest
// die Profile aus der Registry; der Server kennt nur das Manifest.
var notProfiles = map[string]bool{"public": true, "default": true, "default user": true, "all users": true}

// PreviewRules zählt, was rules (schon geprüft, ohne Dubletten) im Stand
// träfen, und liefert die top größten Treffer. Profile sind die Ordner
// direkt unter \Users jedes Volumes mit Buchstaben, außer Public und
// Default; Dateien in Ordnern, die schon eine Regel trifft, zählen dort.
// Hardlinks zählen als Datei ohne Größe, Verknüpfungen nicht.
func PreviewRules(ctx context.Context, s *repo.Store, pc, id backup.ID, rules []string, top int) (Preview, error) {
	p := Preview{Rules: make([]RuleCount, len(rules))}
	index := map[string]int{}
	for i, r := range rules {
		index[strings.ToLower(r)] = i
	}
	var profiles []backupjob.Profile
	m, err := backupjob.NewMatcher(backupjob.MatchConfig{Rules: rules})
	if err != nil {
		return p, err
	}
	// rule liefert den Index der Regel zu einem Treffer des Matchers, -1
	// für einen festen Ausschluss.
	rule := func(mid int) int {
		src, label := m.Rule(mid)
		if src != backupjob.SrcRule {
			return -1
		}
		if i, ok := index[strings.ToLower(label)]; ok {
			return i
		}
		return -1
	}
	type dir struct {
		drive byte
		path  string   // zum Anzeigen, etwa C:\Users\anna
		comps []string // ab der Wurzel, in Kleinbuchstaben
		hit   int      // Index in dirs, -1: kein Treffer
	}
	nodes := map[uint64]dir{}
	var dirs, files []PreviewHit
	addFile := func(h PreviewHit) {
		if top <= 0 {
			return
		}
		at, _ := slices.BinarySearchFunc(files, h.Bytes, func(x PreviewHit, b int64) int {
			switch {
			case x.Bytes > b:
				return -1
			case x.Bytes < b:
				return 1
			}
			return 0
		})
		if at >= top {
			return
		}
		files = slices.Insert(files, at, h)
		if len(files) > top {
			files = files[:top]
		}
	}
	_, err = readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.Kind == manifest.Volume {
			var drive byte
			name := VolumeName(e)
			if len(name) == 2 && name[1] == ':' && ('A' <= name[0]&^0x20 && name[0]&^0x20 <= 'Z') {
				drive = name[0] &^ 0x20
			}
			d := dir{drive: drive, path: name, hit: -1}
			if mid, ok := m.Volume(drive); ok {
				if i := rule(mid); i >= 0 {
					d.hit = len(dirs)
					dirs = append(dirs, PreviewHit{Path: name + `\`, Rule: i, Dir: true})
				}
			}
			nodes[e.ID] = d
			return nil
		}
		parent, ok := nodes[e.Parent]
		if !ok {
			return nil
		}
		counts := e.Kind == manifest.File || e.Kind == manifest.Hardlink
		if parent.hit >= 0 {
			h := &dirs[parent.hit]
			if e.IsContainer() {
				nodes[e.ID] = dir{hit: parent.hit}
			} else if counts {
				h.Files++
				h.Bytes += e.Size
				p.Rules[h.Rule].Files++
				p.Rules[h.Rule].Bytes += e.Size
			}
			return nil
		}
		name := strings.ToLower(e.Name)
		if e.IsContainer() {
			comps := append(slices.Clip(parent.comps), name)
			if len(comps) == 2 && comps[0] == "users" && parent.drive != 0 && !notProfiles[name] {
				profiles = append(profiles, backupjob.Profile{Drive: parent.drive, Dir: []string{"Users", e.Name}})
				if m, err = backupjob.NewMatcher(backupjob.MatchConfig{Rules: rules, Profiles: profiles}); err != nil {
					return err
				}
			}
			d := dir{drive: parent.drive, path: parent.path + `\` + e.Name, comps: comps, hit: -1}
			if mid, ok := m.Dir(parent.drive, comps, backupjob.SrcRule, backupjob.SrcRule); ok {
				if i := rule(mid); i >= 0 {
					d.hit = len(dirs)
					dirs = append(dirs, PreviewHit{Path: d.path, Rule: i, Dir: true})
				}
			}
			nodes[e.ID] = d
			return nil
		}
		if !counts {
			return nil
		}
		if mid, ok := backupjob.File(m.FileRules(parent.drive, parent.comps), name); ok {
			if i := rule(mid); i >= 0 {
				p.Rules[i].Files++
				p.Rules[i].Bytes += e.Size
				addFile(PreviewHit{Path: parent.path + `\` + e.Name, Rule: i, RuleCount: RuleCount{Files: 1, Bytes: e.Size}})
			}
		}
		return nil
	})
	if err != nil {
		return p, err
	}
	p.Top = append(dirs, files...)
	slices.SortStableFunc(p.Top, func(a, b PreviewHit) int {
		switch {
		case a.Bytes > b.Bytes:
			return -1
		case a.Bytes < b.Bytes:
			return 1
		}
		return 0
	})
	if len(p.Top) > top {
		p.Top = p.Top[:max(top, 0)]
	}
	return p, nil
}
