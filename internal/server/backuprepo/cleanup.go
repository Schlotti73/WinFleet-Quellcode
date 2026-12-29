package backuprepo

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
)

// CleanupReport ist das Ergebnis eines Aufräumlaufs.
type CleanupReport struct {
	Deleted []backup.ID // nach der Regel in die Karenz verschoben
	repo.PruneReport
}

// maintMu verhindert, dass Aufräumen und Prüfung im selben Prozess
// gleichzeitig laufen. Zwischen Prozessen (Dienst und Kommandozeile)
// schützen die Transaktionen des Index: Gelöscht wird nur, was in derselben
// Transaktion ungenutzt ist.
var maintMu sync.Mutex

// Rules sagt dem Aufräumen, was bleibt (S10): Rule liefert die Regel eines
// PCs, Keep meldet dauerhaft behaltene Stände. Keep darf nil sein.
type Rules struct {
	Rule func(pc backup.ID) retention.Rule
	Keep func(snap backup.ID) bool
}

// DefaultRules ist die Vorgabe aus S10 ohne behaltene Stände.
var DefaultRules = Rules{Rule: func(backup.ID) retention.Rule { return retention.Default }}

// Cleanup wendet die Regeln auf die Stände jedes PCs an und räumt danach
// auf (Datensicherung-Plan, Abschnitt 6). Tage und Monate gelten in loc.
func Cleanup(ctx context.Context, s *repo.Store, rules Rules, now time.Time, loc *time.Location) (CleanupReport, error) {
	maintMu.Lock()
	defer maintMu.Unlock()
	var rep CleanupReport
	all, err := s.Index.Snapshots(ctx, backup.ID{})
	if err != nil {
		return rep, err
	}
	byPC := map[backup.ID][]retention.Snap{}
	var order []backup.ID
	for _, x := range all {
		if _, ok := byPC[x.PC]; !ok {
			order = append(order, x.PC)
		}
		byPC[x.PC] = append(byPC[x.PC], retention.Snap{ID: x.ID, Created: x.Created, Keep: rules.Keep != nil && rules.Keep(x.ID)})
	}
	for _, pc := range order {
		r := rules.Rule(pc)
		if err := r.Validate(); err != nil {
			return rep, fmt.Errorf("Regel für PC %s: %w", pc, err)
		}
		_, drop := retention.Select(byPC[pc], r, loc)
		if err := s.DeleteSnapshots(ctx, drop, now); err != nil {
			return rep, fmt.Errorf("Stände von PC %s löschen: %w", pc, err)
		}
		rep.Deleted = append(rep.Deleted, drop...)
	}
	rep.PruneReport, err = s.Prune(ctx, repo.PruneOptions{Now: now})
	return rep, err
}

// GB formatiert Bytes für Meldungen und das Audit-Log.
func GB(n int64) string { return fmt.Sprintf("%.1f GB", float64(n)/1e9) }

// Summary fasst einen Lauf für das Audit-Log zusammen.
func (r CleanupReport) Summary() string {
	parts := []string{
		fmt.Sprintf("%d Stände in die Karenz", len(r.Deleted)),
		fmt.Sprintf("%d nach der Karenz gelöscht", len(r.Purged)),
		fmt.Sprintf("%d Packs umgepackt (%s geschrieben)", r.RepackedPacks, GB(r.RepackedBytes)),
		fmt.Sprintf("%d vorgemerkt, %d wieder genutzt", r.Condemned, r.Released),
		fmt.Sprintf("%d Packs gelöscht (%s frei)", r.DeletedPacks, GB(r.Freed)),
		fmt.Sprintf("in der Karenz %d Stände und %d Packs (%s)", r.Pending.Snapshots, r.Pending.Packs, GB(r.Pending.Bytes)),
	}
	if r.Synced > 0 {
		parts = append(parts, fmt.Sprintf("%d Korrekturen am Index", r.Synced))
	}
	if len(r.Damaged) > 0 {
		parts = append(parts, fmt.Sprintf("%d beschädigt", len(r.Damaged)))
	}
	return strings.Join(parts, "; ")
}
