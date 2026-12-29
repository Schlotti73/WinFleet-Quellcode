package web

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
)

// Treffer der Ausschlüsse (Datensicherung-Plan, Abschnitt 5): Für Regeln,
// die schon wirken, stehen die Dateien nicht mehr im Manifest. Die Zahlen
// kommen aus dem Bericht des letzten abgeschlossenen Laufs je PC, in dem
// der Agent die Treffer je Regel zählt; summiert über die PCs des Bereichs.

type ruleHits struct {
	Reports int // PCs des Bereichs mit Bericht
	PCs     int // PCs des Bereichs
	Rows    []ruleHitRow
}

type ruleHitRow struct {
	Rule, Origin string
	Seen         bool // in mindestens einem Bericht, sonst neuer als der letzte Lauf
	protocol.BackupCount
	PCs int // Berichte mit mindestens einem Treffer
}

// loadRuleHits zählt die Treffer der Regeln, die im Bereich gelten.
func (s *Server) loadRuleHits(ctx context.Context, sc scopeInfo, d policy.Data) (ruleHits, error) {
	var h ruleHits
	eff := backupScope(sc, d, upTo(sc, d.Settings))
	if len(eff.Rules) == 0 {
		return h, nil
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return h, err
	}
	_, done, err := s.Store.LatestBackupRuns(ctx)
	if err != nil {
		return h, err
	}
	type sum struct {
		seen bool
		protocol.BackupCount
		pcs int
	}
	sums := map[string]*sum{}
	for _, a := range agents {
		if !inBackupScope(sc, a) {
			continue
		}
		h.PCs++
		run, ok := done[a.ID]
		if !ok {
			continue
		}
		raw, err := s.Store.BackupRunReport(ctx, run.ID)
		if err != nil {
			return h, err
		}
		var rep protocol.BackupReport
		if len(raw) == 0 || json.Unmarshal(raw, &rep) != nil {
			continue
		}
		h.Reports++
		for _, e := range rep.Excluded {
			if e.Source != "rule" {
				continue
			}
			k := strings.ToLower(e.Label)
			x := sums[k]
			if x == nil {
				x = &sum{}
				sums[k] = x
			}
			x.seen = true
			x.Add(e.BackupCount)
			if e.Files > 0 {
				x.pcs++
			}
		}
	}
	for _, r := range eff.Rules {
		row := ruleHitRow{Rule: r.Rule, Origin: r.Origin.Label()}
		if x := sums[strings.ToLower(r.Rule)]; x != nil {
			row.Seen, row.BackupCount, row.PCs = true, x.BackupCount, x.pcs
		}
		h.Rows = append(h.Rows, row)
	}
	return h, nil
}
