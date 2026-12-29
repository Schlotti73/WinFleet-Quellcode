package backuprepo

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
)

// Index der Dateinamen (I25). Das Einlesen neuer Stände macht der Dienst im
// Hintergrund (backuprun.Service.IndexFiles). Hier steht, was sofort gelten
// muss: Gelöschte Stände und entfernte Pfade verschwinden mit derselben
// Änderung. Fehlt der Index, legt ihn nur der Dienst an.

// OpenFiles öffnet den Index zum Repository des Datenordners. Er braucht
// weder das Repository noch die Sperre.
func OpenFiles(ctx context.Context, data string) (*fileindex.Index, error) {
	c, err := LoadConfig(data)
	if err != nil {
		return nil, err
	}
	if !c.Confirmed {
		return nil, ErrUnconfirmed
	}
	return fileindex.Open(ctx, data, c.ID)
}

// syncNames gleicht die Stände im Index ab, wenn es ihn gibt.
func syncNames(ctx context.Context, data string, s *repo.Store) error {
	if !fileindex.Exists(data) {
		return nil
	}
	x, err := fileindex.Open(ctx, data, s.Repo.ID())
	if err != nil {
		return err
	}
	defer x.Close()
	if err := x.Sync(ctx, s); err != nil {
		return fmt.Errorf("Index der Dateinamen: %w", err)
	}
	return nil
}

// ForgetPath nimmt einen Pfad aus dem Index, nachdem RemovePath ihn aus
// allen Ständen des PCs entfernt hat; vor UpdateHealth, sonst liest der
// Dienst alle Stände des PCs neu ein. Auch ohne ForgetPath verschwindet der
// Name mit UpdateHealth, nur kostet es dann das Einlesen.
func ForgetPath(ctx context.Context, data string, s *repo.Store, pc backup.ID, path string) error {
	if !fileindex.Exists(data) {
		return nil
	}
	x, err := fileindex.Open(ctx, data, s.Repo.ID())
	if err != nil {
		return err
	}
	defer x.Close()
	return x.RemovePath(ctx, s, pc, path)
}

// MaintenanceDue meldet, ob der Dienst Aufräumen oder Prüfung ausführen
// will. Lange Arbeiten am Repository machen dann Pause, weil die Wartung es
// für sich braucht.
func MaintenanceDue(data string, now time.Time, loc *time.Location) bool {
	sched, err := LoadSchedule(data)
	if err != nil {
		return false
	}
	state, err := LoadState(data)
	if err != nil {
		return false
	}
	reqs, _ := Requests(data)
	for _, task := range []string{TaskCleanup, TaskSample, TaskStructure} {
		if _, asked := reqs[task]; asked || Due(state[task], Every[task], sched.Slot(now, loc), now) {
			return true
		}
	}
	return false
}

// PathParts zerlegt einen Pfad wie C:\Users\anna; leer ergibt keine Teile.
func PathParts(path string) ([]string, error) {
	if strings.TrimRight(path, `\`) == "" {
		return nil, nil
	}
	return manifest.SplitPath(path)
}

// named meldet, ob ein Eintrag so heißt; Volumes über ihre Bezeichnung.
func named(e manifest.Entry, name string) bool {
	if e.Kind == manifest.Volume {
		return VolumeName(e) == name || e.Name == name
	}
	return e.Name == name
}

// ReadFolder liefert denselben Ordner wie fileindex.Index.Folder, aber aus
// dem Manifest, für Stände, die noch nicht im Index sind. Fassungen kennt es
// nicht.
func ReadFolder(ctx context.Context, s *repo.Store, pc, id backup.ID, path []string, limit int) (fileindex.Folder, error) {
	level := map[uint64]int{0: 0}                   // Ordner auf dem Weg → Zahl passender Teile
	lists := make([][]fileindex.Entry, len(path)+1) // Inhalt je Ordner auf dem Weg
	names := make([]string, len(path))
	kids := make([]map[uint64]int, len(path)+1) // Ordner je Stufe → Platz in lists
	hasDirs := map[uint64]bool{}
	fs := files{}
	depth := 0
	_, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		fs.note(e)
		if e.IsContainer() && e.Parent != 0 {
			hasDirs[e.Parent] = true
		}
		n, on := level[e.Parent]
		if !on {
			return nil
		}
		fs.resolve(&e)
		x := fileindex.Entry{Name: e.Name, Kind: e.Kind, Size: e.Size, Target: e.Target}
		if e.Kind == manifest.Volume {
			x.Name, x.Target = VolumeName(e), e.Name
		}
		if e.ModTime != 0 {
			x.Modified = time.Unix(0, e.ModTime)
		}
		if e.IsContainer() {
			if kids[n] == nil {
				kids[n] = map[uint64]int{}
			}
			kids[n][e.ID] = len(lists[n])
			if n < len(path) && names[n] == "" && named(e, path[n]) {
				level[e.ID] = n + 1
				names[n], depth = x.Name, n+1
			}
		}
		lists[n] = append(lists[n], x)
		return nil
	})
	var f fileindex.Folder
	if err != nil {
		return f, err
	}
	f.Path, f.Missing, f.Entries = names[:depth], depth < len(path), lists[depth]
	for i := 0; i <= depth; i++ {
		var tree []fileindex.Branch
		for eid, at := range kids[i] {
			tree = append(tree, fileindex.Branch{Name: lists[i][at].Name, Kids: hasDirs[eid]})
		}
		fileindex.SortBranches(tree)
		f.Tree = append(f.Tree, tree)
	}
	fileindex.SortEntries(f.Entries)
	if limit > 0 && len(f.Entries) > limit {
		f.More, f.Entries = len(f.Entries)-limit, f.Entries[:limit]
	}
	return f, nil
}

// Locate sucht Einträge nach ihren genauen Pfaden in einem Durchgang und
// liefert sie in derselben Reihenfolge; ErrNoEntry, wenn einer fehlt.
func Locate(ctx context.Context, s *repo.Store, pc, id backup.ID, paths [][]string) (repo.Snapshot, []Item, error) {
	out := make([]Item, len(paths))
	open := len(paths)
	type at struct{ path, depth int }
	level := map[uint64][]at{}
	for i := range paths {
		level[0] = append(level[0], at{i, 0})
	}
	nodes := map[uint64]node{}
	fs := files{}
	snap, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
		}
		fs.note(e)
		for _, w := range level[e.Parent] {
			parts := paths[w.path]
			if w.depth >= len(parts) || out[w.path].ID != 0 || !named(e, parts[w.depth]) {
				continue
			}
			if w.depth+1 < len(parts) {
				if e.IsContainer() {
					level[e.ID] = append(level[e.ID], at{w.path, w.depth + 1})
				}
				continue
			}
			x := e
			found := fs.resolve(&x)
			out[w.path] = Item{Entry: x, Path: pathOf(append(chain(nodes, e.Parent), e)), Missing: !found}
			if open--; open == 0 {
				return errStop
			}
		}
		return nil
	})
	if err == errStop {
		err = nil
	}
	if err == nil && open > 0 {
		i := slices.IndexFunc(out, func(it Item) bool { return it.ID == 0 })
		err = fmt.Errorf("%w: %s", ErrNoEntry, strings.Join(paths[i], `\`))
	}
	return snap, out, err
}
