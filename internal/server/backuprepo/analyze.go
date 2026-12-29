package backuprepo

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Auswertung des letzten Stands eines PCs für backup-repo analyze: woraus er
// besteht und was davon auch andere PCs haben. Liest nur.

// Group fasst Dateien zusammen, etwa einen Ordner oder eine Dateiart. Own
// und Shared zählen jeden Chunk im Stand einmal, bei der ersten Datei, in der
// er vorkommt. Deshalb ist ihre Summe meist kleiner als Size.
type Group struct {
	Name   string
	Files  int64
	Size   int64 // Summe der Dateigrößen
	Own    repo.Amount
	Shared repo.Amount // auch in Ständen anderer PCs
}

func (g *Group) chunk(u repo.ChunkUse) {
	a := &g.Own
	if u.Shared {
		a = &g.Shared
	}
	a.Chunks++
	a.Raw += u.Raw
	a.Stored += u.Stored
}

// Analysis ist die Auswertung eines Stands.
type Analysis struct {
	Snapshot repo.Snapshot
	Total    Group
	Small    Group   // Dateien bis zur kleinsten Größe eines Chunks
	Folders  []Group // größter zuerst
	Types    []Group // größter zuerst

	files map[pathKey]content
}

type pathKey [16]byte

// content steht für den Inhalt einer Datei: gleiche Chunks, gleicher Inhalt.
type content struct {
	size int64
	sum  [16]byte
}

// Analyze wertet den letzten Stand des PCs aus. repo.ErrNotFound: Der PC hat
// keinen.
func Analyze(ctx context.Context, s *repo.Store, pc backup.ID) (Analysis, error) {
	snaps, err := s.Index.Snapshots(ctx, pc)
	if err != nil {
		return Analysis{}, err
	}
	if len(snaps) == 0 {
		return Analysis{}, fmt.Errorf("%w: kein Stand von PC %s", repo.ErrNotFound, pc)
	}
	chunks, err := s.Index.ChunksOf(ctx, pc)
	if err != nil {
		return Analysis{}, err
	}
	a := Analysis{files: map[pathKey]content{}}
	folders, types := map[string]*Group{}, map[string]*Group{}
	get := func(m map[string]*Group, name string) *Group {
		g := m[name]
		if g == nil {
			g = &Group{Name: name}
			m[name] = g
		}
		return g
	}
	dirs := map[uint64]string{}
	a.Snapshot, err = readSnapshot(ctx, s, pc, snaps[len(snaps)-1].ID, func(e manifest.Entry) error {
		if e.Kind == manifest.Volume {
			dirs[e.ID] = VolumeName(e)
			return nil
		}
		p := dirs[e.Parent] + `\` + e.Name
		if e.Kind == manifest.Dir {
			dirs[e.ID] = p
			return nil
		}
		if e.Kind != manifest.File {
			return nil
		}
		groups := []*Group{&a.Total, get(folders, folderGroup(dirs[e.Parent])), get(types, typeGroup(e.Name))}
		if e.Size <= chunker.MinSize {
			groups = append(groups, &a.Small)
		}
		for _, g := range groups {
			g.Files++
			g.Size += e.Size
		}
		sum := sha256.New()
		for _, h := range e.Chunks {
			sum.Write(h[:])
			u, ok := chunks[h]
			if !ok {
				continue // schon gezählt, oder nach einer Prüfung nicht mehr im Index
			}
			delete(chunks, h)
			for _, g := range groups {
				g.chunk(u)
			}
		}
		if e.Size > 0 {
			c := content{size: e.Size}
			copy(c.sum[:], sum.Sum(nil))
			a.files[keyOf(p)] = c
		}
		return nil
	})
	a.Folders, a.Types = bySize(folders), bySize(types)
	return a, err
}

func keyOf(p string) (k pathKey) {
	h := sha256.Sum256([]byte(strings.ToLower(p)))
	copy(k[:], h[:])
	return k
}

func bySize(m map[string]*Group) []Group {
	out := make([]Group, 0, len(m))
	for _, g := range m {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int { return cmp.Or(cmp.Compare(b.Size, a.Size), strings.Compare(a.Name, b.Name)) })
	return out
}

// MostShared liefert die Gruppen mit gemeinsamen Daten, größter Anteil
// zuerst.
func MostShared(gs []Group) []Group {
	out := slices.DeleteFunc(slices.Clone(gs), func(g Group) bool { return g.Shared.Raw == 0 })
	slices.SortStableFunc(out, func(a, b Group) int { return cmp.Compare(b.Shared.Raw, a.Shared.Raw) })
	return out
}

// folderGroup kürzt einen Ordner auf die Ebene, auf der sich PCs vergleichen
// lassen: C:\ProgramData\Microsoft, C:\Users\*\AppData\Local, D:\Daten. Der
// Name des Profils fällt weg, damit er nicht in der Ausgabe steht und Profile
// zusammenzählen.
func folderGroup(dir string) string {
	c := strings.Split(dir, `\`)
	if len(c) == 1 {
		return dir + `\`
	}
	n := 2
	switch strings.ToLower(c[1]) {
	case "users":
		if len(c) > 2 {
			c[2] = "*"
		}
		n = 4
		if len(c) > 3 && strings.EqualFold(c[3], "AppData") {
			n = 5
		}
	case "programdata", "program files", "program files (x86)", "windows.old":
		n = 3
	}
	return strings.Join(c[:min(n, len(c))], `\`)
}

// typeGroup ist die Endung in Kleinbuchstaben. Lange Endungen sind meist
// keine, sondern Teil eines Namens.
func typeGroup(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if ext == "" || ext == "." || len(ext) > 12 {
		return "(ohne)"
	}
	return ext
}

// PathMatch vergleicht zwei Stände über gleiche Pfade. Size ist die Größe
// beim ersten PC.
type PathMatch struct {
	Same      Count // gleicher Inhalt
	SameSize  Count // gleiche Größe, anderer Inhalt
	Different Count // andere Größe
}

// Count zählt Dateien und ihre Größe.
type Count struct{ Files, Size int64 }

// ComparePaths vergleicht die Dateien mit Inhalt, die in beiden Ständen unter
// demselben Pfad liegen. Fände die Deduplizierung gleiche Daten nicht, fiele
// es hier auf: Same wäre klein und SameSize groß.
func ComparePaths(a, b Analysis) PathMatch {
	var m PathMatch
	for k, x := range a.files {
		y, ok := b.files[k]
		if !ok {
			continue
		}
		c := &m.Different
		switch {
		case x == y:
			c = &m.Same
		case x.size == y.size:
			c = &m.SameSize
		}
		c.Files++
		c.Size += x.size
	}
	return m
}
