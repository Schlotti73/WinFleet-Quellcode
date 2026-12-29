package releases

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

const (
	// KeepNewest: so viele der neuesten Agent-Versionen bleiben immer.
	KeepNewest = 3
	// keepApproved: Die höchste freigegebene Version ist der Maßstab für
	// „veraltet“ und das Setup der Token-Seite. Die davor bleibt, weil sie
	// es nach einem Zurückziehen der Freigabe wieder wird.
	keepApproved = 2
	// KeepRecent: So lange bleibt eine ältere Version, die jemand bewusst
	// importiert, obwohl schon eine neuere da war (E44). Für alles andere gilt
	// keine Frist; sonst blieben nach mehreren Releases in einer Woche alle.
	KeepRecent = 7 * 24 * time.Hour
	// trashPrefix kennzeichnet Ordner, die gerade gelöscht werden. Der Punkt
	// hält sie aus der .wfbak.
	trashPrefix = ".weg-"
)

// Keep nennt die Agent-Versionen, die bleiben, jede mit dem Grund für die
// Oberfläche. Eine laufende Version braucht der PC nicht vom Server: Er lädt
// nur während eines Updates. Es bleiben
//
//   - die KeepNewest neuesten und die letzten freigegebenen Versionen,
//   - Ziele offener Aufträge agent.update (open),
//   - die Zwischenschritte: Verlangt eine neue Version einen Mindeststand,
//     den ein PC (pcs, die Versionen der aktiven) nicht hat, führt der Weg
//     über eine ältere,
//   - für KeepRecent eine bewusst importierte ältere,
//   - ohne Prüfung importierte Versionen (nur VM-Proben).
//
// agents steht wie bei AgentReleases, neueste zuerst.
func Keep(agents []store.AgentRelease, pcs, open []string, now time.Time) map[string]string {
	keep := map[string]string{}
	because := func(v, why string) {
		if keep[v] == "" {
			keep[v] = why
		}
	}
	var verified []store.AgentRelease
	approved := 0
	for _, r := range agents {
		if !r.Verified {
			because(r.Version, "ohne Prüfung importiert, nur für VM-Proben")
			continue
		}
		if verified = append(verified, r); len(verified) <= KeepNewest {
			because(r.Version, fmt.Sprintf("eine der %d neuesten", KeepNewest))
		}
		if !r.ApprovedAt.IsZero() {
			switch approved++; {
			case approved == 1:
				because(r.Version, "freigegeben")
			case approved <= keepApproved:
				because(r.Version, "davor freigegeben, gilt wieder nach einem Zurückziehen")
			}
		}
	}
	for _, v := range open {
		because(v, "Ziel eines offenen Updates")
	}
	for _, pc := range pcs {
		for v := pc; protocol.ValidVersion(v); {
			next := ""
			for _, r := range verified {
				if release.Compare(r.Version, v) > 0 && release.Compare(r.MinVersion, v) <= 0 {
					next = r.Version
					break
				}
			}
			if next == "" {
				break
			}
			because(next, "Zwischenschritt für PCs mit Agent "+pc)
			v = next
		}
	}
	for i, r := range verified {
		if until := r.ImportedAt.Add(KeepRecent); now.Before(until) && after(r.ImportedAt, verified[:i], func(x store.AgentRelease) time.Time { return x.ImportedAt }) {
			because(r.Version, "bewusst importiert, bleibt bis "+until.Local().Format("02.01.2006"))
		}
	}
	return keep
}

// after meldet, ob at nach dem Import einer der neueren Versionen liegt.
func after[T any](at time.Time, newer []T, imported func(T) time.Time) bool {
	return slices.ContainsFunc(newer, func(x T) bool { return at.After(imported(x)) })
}

// Obsolete nennt die Agent-Versionen, die niemand mehr braucht (Keep), und
// die Laufzeitpakete, die keine bleibende Version nennt. Das neueste
// Laufzeitpaket bleibt immer, ein bewusst importiertes älteres für KeepRecent.
func Obsolete(agents []store.AgentRelease, runtimes []store.RuntimeRelease, pcs, open []string, now time.Time) (dropAgents, dropRuntimes []string) {
	keep := Keep(agents, pcs, open, now)
	used := map[string]bool{}
	for _, r := range agents {
		if keep[r.Version] != "" {
			used[r.Runtime.Version] = true
		} else {
			dropAgents = append(dropAgents, r.Version)
		}
	}
	for i, r := range runtimes {
		recent := now.Sub(r.ImportedAt) < KeepRecent && after(r.ImportedAt, runtimes[:i], func(x store.RuntimeRelease) time.Time { return x.ImportedAt })
		if i > 0 && !used[r.Version] && !recent {
			dropRuntimes = append(dropRuntimes, r.Version)
		}
	}
	return dropAgents, dropRuntimes
}

// CleanupReport ist das Ergebnis eines Aufräumens.
type CleanupReport struct {
	Agents, Runtimes []string // gelöschte Versionen
	Leftovers        []string // Ordner ohne Eintrag, etwa aus einem abgebrochenen Import
	Freed            int64
}

// Empty: nichts gelöscht.
func (c CleanupReport) Empty() bool { return len(c.Agents)+len(c.Runtimes)+len(c.Leftovers) == 0 }

// Summary fasst das Ergebnis in einer Zeile zusammen.
func (c CleanupReport) Summary() string {
	if c.Empty() {
		return "nichts zu löschen"
	}
	var parts []string
	if len(c.Agents) > 0 {
		parts = append(parts, "Agent "+strings.Join(c.Agents, ", "))
	}
	if len(c.Runtimes) > 0 {
		parts = append(parts, "Laufzeitpaket "+strings.Join(c.Runtimes, ", "))
	}
	if len(c.Leftovers) > 0 {
		parts = append(parts, "Reste "+strings.Join(c.Leftovers, ", "))
	}
	return fmt.Sprintf("%s; %.0f MB", strings.Join(parts, "; "), float64(c.Freed)/(1<<20))
}

// Cleanup löscht, was Obsolete nennt: erst den Eintrag in der Datenbank samt
// Audit-Log, dann die Dateien mit dem Setup. Bleiben Dateien liegen, etwa
// weil gerade jemand das Setup lädt, holt sie der nächste Durchgang als Rest
// ohne Eintrag. dry löscht nichts und nennt nur, was gelöscht würde.
// Der Aufrufer hält die Sperre der Installation, damit kein Import
// dazwischenkommt.
func (r *Repo) Cleanup(ctx context.Context, st *store.Store, a store.Actor, now time.Time, dry bool) (CleanupReport, error) {
	var rep CleanupReport
	agents, err := st.AgentReleases(ctx)
	if err != nil {
		return rep, err
	}
	runtimes, err := st.RuntimeReleases(ctx)
	if err != nil {
		return rep, err
	}
	pcs, err := st.ListAgents(ctx)
	if err != nil {
		return rep, err
	}
	open, err := st.OpenUpdateVersions(ctx, now)
	if err != nil {
		return rep, err
	}
	var versions []string
	for _, p := range pcs {
		if p.Status == store.StatusActive {
			versions = append(versions, p.AgentVersion)
		}
	}
	rep.Agents, rep.Runtimes = Obsolete(agents, runtimes, versions, open, now)

	known := map[string]bool{} // kind/version, was bleibt
	mark := func(on bool, kind string, list ...string) {
		for _, v := range list {
			known[kind+"/"+v] = on
			if kind == release.KindAgent {
				known[release.KindSetup+"/"+v] = on
			}
		}
	}
	for _, x := range agents {
		mark(true, release.KindAgent, x.Version)
	}
	for _, x := range runtimes {
		mark(true, release.KindRuntime, x.Version)
	}
	mark(false, release.KindAgent, rep.Agents...)
	mark(false, release.KindRuntime, rep.Runtimes...)
	dropped := map[string]bool{}
	for k, on := range known {
		dropped[k] = !on
	}

	if !dry && len(rep.Agents)+len(rep.Runtimes) > 0 {
		if err := st.DeleteReleases(ctx, a, rep.Agents, rep.Runtimes, now); err != nil {
			return CleanupReport{}, err
		}
	}
	var errs []error
	for _, kind := range []string{release.KindAgent, release.KindSetup, release.KindRuntime} {
		entries, err := os.ReadDir(filepath.Join(r.Dir, kind))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		for _, e := range entries {
			n := e.Name()
			key := kind + "/" + n
			if !e.IsDir() || known[key] {
				continue
			}
			trash := strings.HasPrefix(n, trashPrefix)
			if !dropped[key] && !trash {
				// Ohne Eintrag: nur eigene Ordner und nur, wenn sie alt
				// sind; ein Import legt die Dateien vor dem Eintrag ab.
				fi, err := e.Info()
				if err != nil || now.Sub(fi.ModTime()) < KeepRecent || !protocol.ValidVersion(strings.TrimSuffix(n, ".neu")) {
					continue
				}
			}
			size, err := r.discard(kind, n, trash, dry)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			rep.Freed += size
			if !dropped[key] {
				rep.Leftovers = append(rep.Leftovers, key)
			}
		}
	}
	return rep, errors.Join(errs...)
}

// discard löscht einen Ordner der Ablage. Er wird zuerst umbenannt: Hält
// noch jemand eine Datei darin offen, scheitert das unter Windows, und es
// bleibt alles statt der Hälfte.
func (r *Repo) discard(kind, name string, trash, dry bool) (int64, error) {
	d := filepath.Join(r.Dir, kind, name)
	var size int64
	err := filepath.WalkDir(d, func(_ string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		size += fi.Size()
		return nil
	})
	if err != nil || dry {
		return size, err
	}
	if !trash {
		tmp := filepath.Join(r.Dir, kind, trashPrefix+name)
		if err := os.RemoveAll(tmp); err != nil {
			return 0, err
		}
		if err := os.Rename(d, tmp); err != nil {
			return 0, err
		}
		d = tmp
	}
	return size, os.RemoveAll(d)
}
