package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Vorschau der Ausschlüsse (B4): Was die eingetragenen Regeln im letzten
// Stand jedes PCs des Bereichs träfen, bevor sie gespeichert sind. Liest
// je PC das ganze Manifest; gespeichert wird nichts.

const previewTop = 20

type previewPage struct {
	Scope   scopeInfo
	Rows    []previewRow
	Top     []previewHit
	PCs     int // aktive PCs im Bereich
	Stands  int // davon mit Stand
	Missing int // Stand nicht mehr im Repository
	Took    time.Duration
}

type previewRow struct {
	Rule    string
	Applied bool // schon gespeichert: im Stand steht nur noch, was älter ist
	backuprepo.RuleCount
	PCs int // PCs mit mindestens einem Treffer
}

type previewHit struct {
	PC   store.Agent
	Rule string
	backuprepo.PreviewHit
}

// inBackupScope meldet, ob ein PC zum Bereich gehört.
func inBackupScope(sc scopeInfo, a store.Agent) bool {
	return a.Status == store.StatusActive && (sc.Scope == store.ScopeGlobal ||
		(sc.Scope == store.ScopeGroup && a.GroupID == sc.GroupID) || (sc.Scope == store.ScopePC && a.ID == sc.ID))
}

func (s *Server) postBackupPreview(w http.ResponseWriter, r *http.Request) {
	sc, d, ok := s.settingsScope(w, r)
	if !ok {
		return
	}
	rules, err := parseRules(r.PostFormValue("regeln"))
	if err == nil && len(rules) == 0 {
		err = errors.New("Für die Vorschau mindestens einen Ausschluss eintragen.")
	}
	if err != nil {
		s.renderBackupSettings(w, r, sc, d, r.PostForm, err.Error())
		return
	}
	ctx := r.Context()
	p := previewPage{Scope: sc}
	saved := map[string]bool{}
	for _, r := range backupScope(sc, d, upTo(sc, d.Settings)).Rules {
		saved[strings.ToLower(r.Rule)] = true
	}
	for _, rule := range rules {
		p.Rows = append(p.Rows, previewRow{Rule: rule, Applied: saved[strings.ToLower(rule)]})
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_, done, err := s.Store.LatestBackupRuns(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var todo []store.Agent
	for _, a := range agents {
		if !inBackupScope(sc, a) {
			continue
		}
		p.PCs++
		if done[a.ID].Snapshot != "" {
			todo = append(todo, a)
		}
	}
	start := time.Now()
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		for _, a := range todo {
			pc, err1 := backup.ParseID(a.ID)
			snap, err2 := backup.ParseID(done[a.ID].Snapshot)
			if err1 != nil || err2 != nil {
				continue
			}
			pv, err := backuprepo.PreviewRules(ctx, rs, pc, snap, rules, previewTop)
			if errors.Is(err, repo.ErrNotFound) {
				p.Missing++
				continue
			}
			if err != nil {
				return err
			}
			p.Stands++
			for i, c := range pv.Rules {
				p.Rows[i].Files += c.Files
				p.Rows[i].Bytes += c.Bytes
				if c.Files > 0 {
					p.Rows[i].PCs++
				}
			}
			for _, h := range pv.Top {
				p.Top = append(p.Top, previewHit{PC: a, Rule: rules[h.Rule], PreviewHit: h})
			}
		}
		return nil
	})
	if s.repoError(w, r, err) {
		return
	}
	p.Took = time.Since(start).Round(100 * time.Millisecond)
	slices.SortStableFunc(p.Top, func(a, b previewHit) int {
		switch {
		case a.Bytes > b.Bytes:
			return -1
		case a.Bytes < b.Bytes:
			return 1
		}
		return 0
	})
	if len(p.Top) > previewTop {
		p.Top = p.Top[:previewTop]
	}
	s.render(w, r, http.StatusOK, "settings_backup_preview.html", page{Title: "Vorschau der Ausschlüsse " + sc.Label, Nav: "settings-backup", Data: p})
}
