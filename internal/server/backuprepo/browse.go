package backuprepo

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Stände durchsuchen und herunterladen (B5). Jede Funktion liest das
// Manifest einmal ganz. Das Webinterface nimmt zum Durchsuchen den Index der
// Dateinamen (I25, files.go) und liest das Manifest nur für Inhalte.

// ErrNoEntry: Diesen Eintrag gibt es im Stand nicht.
var ErrNoEntry = errors.New("Eintrag im Stand nicht gefunden")

// Listing ist der Inhalt eines Ordners in einem Stand.
type Listing struct {
	Snapshot repo.Snapshot
	// Crumbs sind die Ordner von der Wurzel bis zum gezeigten, leer für die
	// Liste der Volumes.
	Crumbs  []manifest.Entry
	Entries []manifest.Entry // Ordner zuerst, dann nach Name
	More    int              // über limit hinaus
}

// Path liefert den Pfad des gezeigten Ordners, etwa C:\Users\anna.
func (l Listing) Path() string { return pathOf(l.Crumbs) }

// PathTo liefert den Pfad eines Eintrags im gezeigten Ordner.
func (l Listing) PathTo(e manifest.Entry) string { return pathOf(append(slices.Clip(l.Crumbs), e)) }

func pathOf(chain []manifest.Entry) string {
	parts := make([]string, 0, len(chain))
	for _, e := range chain {
		if e.Kind == manifest.Volume {
			parts = append(parts, VolumeName(e))
			continue
		}
		parts = append(parts, e.Name)
	}
	return strings.Join(parts, `\`)
}

// VolumeName ist die Bezeichnung eines Volumes, sonst seine GUID.
func VolumeName(e manifest.Entry) string {
	if e.Label != "" {
		return e.Label
	}
	return e.Name
}

// node merkt sich von Volumes und Ordnern, was für Pfade nötig ist.
type node struct {
	parent uint64
	e      manifest.Entry
}

// readSnapshot liest den Stand des PCs pc und geht sein Manifest durch.
func readSnapshot(ctx context.Context, s *repo.Store, pc, id backup.ID, visit func(manifest.Entry) error) (repo.Snapshot, error) {
	snap, err := s.Repo.ReadSnapshot(id)
	if err != nil {
		return snap, err
	}
	if snap.PC != pc {
		return snap, fmt.Errorf("%w: Stand %s gehört zu einem anderen PC", repo.ErrNotFound, id)
	}
	mr, err := manifest.NewReader(s.Open(ctx, snap.Manifest))
	if err != nil {
		return snap, err
	}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			return snap, nil
		}
		if err != nil {
			return snap, err
		}
		if err := visit(e); err != nil {
			return snap, err
		}
	}
}

func chain(nodes map[uint64]node, id uint64) []manifest.Entry {
	var out []manifest.Entry
	for id != 0 {
		n, ok := nodes[id]
		if !ok {
			return nil
		}
		out = append(out, n.e)
		id = n.parent
	}
	slices.Reverse(out)
	return out
}

// List liefert den Inhalt des Ordners dir (0: die Volumes) im Stand id des
// PCs pc, höchstens limit Einträge.
func List(ctx context.Context, s *repo.Store, pc, id backup.ID, dir uint64, limit int) (Listing, error) {
	var l Listing
	nodes := map[uint64]node{}
	sizes := map[uint64]int64{} // für die Größe von Hardlinks
	found := dir == 0
	snap, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
			found = found || e.ID == dir
		}
		switch e.Kind {
		case manifest.File:
			sizes[e.ID] = e.Size
		case manifest.Hardlink:
			e.Size = sizes[e.Link]
		}
		if e.Parent == dir && (dir != 0 || e.Kind == manifest.Volume) {
			e.Chunks = nil
			l.Entries = append(l.Entries, e)
		}
		return nil
	})
	l.Snapshot = snap
	if err != nil {
		return l, err
	}
	if !found || (dir != 0 && !nodes[dir].e.IsContainer()) {
		return l, ErrNoEntry
	}
	l.Crumbs = chain(nodes, dir)
	slices.SortFunc(l.Entries, func(a, b manifest.Entry) int {
		if a.IsContainer() != b.IsContainer() {
			if a.IsContainer() {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(VolumeName(a)), strings.ToLower(VolumeName(b)))
	})
	if limit > 0 && len(l.Entries) > limit {
		l.More, l.Entries = len(l.Entries)-limit, l.Entries[:limit]
	}
	return l, nil
}

// Item ist ein Eintrag mit seinem Pfad im Stand.
type Item struct {
	manifest.Entry
	Path string // voller Pfad, etwa C:\Users\anna\a.txt
	Rel  string // beim Durchgehen eines Ordners: Pfad darunter mit /
	// Missing: ein Hardlink, dessen Datei nicht bekannt ist (beim
	// Durchgehen eines Ordners: außerhalb). Sonst tragen Hardlinks Chunks
	// und Größe ihrer Datei.
	Missing bool
}

// fileRef ist, was ein Hardlink von seiner Datei braucht.
type fileRef struct {
	chunks []backup.Hash
	size   int64
}

// files merkt sich Dateien für Hardlinks, die nach ihnen kommen.
type files map[uint64]fileRef

func (f files) note(e manifest.Entry) {
	if e.Kind == manifest.File {
		f[e.ID] = fileRef{e.Chunks, e.Size}
	}
}

// resolve gibt einem Hardlink Chunks und Größe seiner Datei; false, wenn
// sie nicht bekannt ist.
func (f files) resolve(e *manifest.Entry) bool {
	if e.Kind != manifest.Hardlink {
		return true
	}
	r, ok := f[e.Link]
	e.Chunks, e.Size = r.chunks, r.size
	return ok
}

// Find liefert einen Eintrag samt Pfad. Bei einem Hardlink liefert es die
// Chunks der Datei, auf die er zeigt.
func Find(ctx context.Context, s *repo.Store, pc, id backup.ID, entry uint64) (Item, error) {
	nodes := map[uint64]node{}
	fs := files{}
	var it Item
	var ok bool
	_, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
		}
		if e.ID == entry {
			found := fs.resolve(&e)
			it, ok = Item{Entry: e, Path: pathOf(append(chain(nodes, e.Parent), e)), Missing: !found}, true
			return errStop
		}
		fs.note(e) // nur bis zum gesuchten Eintrag
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	if err == nil && !ok {
		err = ErrNoEntry
	}
	return it, err
}

var errStop = errors.New("gefunden")

// Walk geht den Ordner root mit allem darunter durch, Eltern vor Kindern.
// Hardlinks auf eine Datei im selben Ordner tragen deren Chunks und Größe,
// die übrigen Missing; Verknüpfungen nennt der Aufrufer nur.
func Walk(ctx context.Context, s *repo.Store, pc, id backup.ID, root uint64, fn func(Item) error) error {
	inside, err := walk(ctx, s, pc, id, map[uint64]string{root: ""}, fn)
	if err == nil && !inside {
		err = ErrNoEntry
	}
	return err
}

// WalkItems geht die Einträge aus Locate mit allem darunter durch, für ein
// ZIP: einen einzelnen Ordner ohne ihn selbst, mehrere Einträge unter ihrem
// Namen. Dateien brauchen dafür kein Manifest mehr.
func WalkItems(ctx context.Context, s *repo.Store, pc, id backup.ID, items []Item, fn func(Item) error) error {
	roots := map[uint64]string{}
	for _, it := range items {
		it.Rel = strings.TrimSuffix(it.Name, ":")
		if it.Kind == manifest.Volume {
			it.Rel = strings.TrimSuffix(VolumeName(it.Entry), ":")
		}
		if it.IsContainer() {
			if len(items) == 1 {
				roots[it.ID] = ""
				break
			}
			roots[it.ID] = it.Rel
		}
		if err := fn(it); err != nil {
			return err
		}
	}
	if len(roots) == 0 {
		return nil
	}
	_, err := walk(ctx, s, pc, id, roots, fn)
	return err
}

// walk geht alles unter den Ordnern in rel durch; rel nennt zu jedem den
// Pfad davor. found: Es gab einen davon.
func walk(ctx context.Context, s *repo.Store, pc, id backup.ID, rel map[uint64]string, fn func(Item) error) (found bool, err error) {
	nodes := map[uint64]node{}
	fs := files{}
	_, err = readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
		}
		if _, root := rel[e.ID]; root {
			found = true
			if !e.IsContainer() {
				return fmt.Errorf("%w: kein Ordner", ErrNoEntry)
			}
			return nil
		}
		base, under := rel[e.Parent]
		if !under {
			return nil
		}
		name := e.Name
		if e.Kind == manifest.Volume {
			name = VolumeName(e)
		}
		r := name
		if base != "" {
			r = base + "/" + name
		}
		if e.IsContainer() {
			rel[e.ID] = r
		}
		fs.note(e)
		known := fs.resolve(&e)
		return fn(Item{Entry: e, Path: pathOf(append(chain(nodes, e.Parent), e)), Rel: r, Missing: !known})
	})
	return found, err
}

// Resolve sucht einen Eintrag nach seinem Pfad, etwa C:\Users\anna, ohne
// Rücksicht auf Groß- und Kleinschreibung; das Volume per Bezeichnung oder
// GUID. Ein leerer Pfad ergibt ID 0, alle Volumes.
func Resolve(ctx context.Context, s *repo.Store, pc, id backup.ID, path string) (Item, error) {
	if strings.TrimRight(path, `\`) == "" {
		return Item{}, nil
	}
	parts, err := manifest.SplitPath(path)
	if err != nil {
		return Item{}, err
	}
	nodes := map[uint64]node{}
	fs := files{}
	level := map[uint64]int{0: 0} // Eintrag → Zahl der passenden Teile bis dorthin
	var it Item
	var ok bool
	_, err = readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
		}
		fs.note(e)
		n, under := level[e.Parent]
		if !under || n >= len(parts) {
			return nil
		}
		match := strings.EqualFold(e.Name, parts[n])
		if e.Kind == manifest.Volume {
			match = match || strings.EqualFold(e.Label, parts[n])
		}
		if !match {
			return nil
		}
		if n+1 == len(parts) {
			found := fs.resolve(&e)
			it, ok = Item{Entry: e, Path: pathOf(append(chain(nodes, e.Parent), e)), Missing: !found}, true
			return errStop
		}
		if e.IsContainer() {
			level[e.ID] = n + 1
		}
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	if err == nil && !ok {
		err = fmt.Errorf("%w: %s", ErrNoEntry, path)
	}
	return it, err
}
