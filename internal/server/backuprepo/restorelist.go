package backuprepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// ErrNotRestorable: Verknüpfungen lassen sich nicht zurückschreiben.
var ErrNotRestorable = errors.New("Verknüpfungen lassen sich nicht zurückschreiben, nur Dateien und Ordner")

// RestorePlan ist der Ausschnitt eines Stands für backup.restore: die Ordner
// bis zum Eintrag, der Eintrag und alles darunter.
type RestorePlan struct {
	pc, id backup.ID
	entry  uint64
	head   manifest.Header
	above  map[uint64]bool // Ordner bis zum Eintrag
	// outside: Dateien außerhalb des Ausschnitts, auf die Hardlinks darin
	// zeigen. Der erste dieser Hardlinks wird in der Liste zur Datei.
	outside map[uint64]bool
}

// PlanRestore prüft Stand und Eintrag und bereitet die Liste vor. Es liest
// das Manifest einmal, Write noch einmal; so steht kein Chunk einer Datei
// außerhalb unnötig im Speicher.
func PlanRestore(ctx context.Context, s *repo.Store, pc, id backup.ID, entry uint64) (*RestorePlan, error) {
	p := &RestorePlan{pc: pc, id: id, entry: entry, above: map[uint64]bool{}, outside: map[uint64]bool{}}
	parents := map[uint64]uint64{}
	inside := map[uint64]bool{} // Ordner und Dateien im Ausschnitt
	found := false
	snap, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			parents[e.ID] = e.Parent
		}
		switch {
		case e.ID == entry:
			if !e.IsContainer() && e.Kind != manifest.File && e.Kind != manifest.Hardlink {
				return ErrNotRestorable
			}
			found = true
			for up := e.Parent; up != 0; up = parents[up] {
				p.above[up] = true
			}
		case !inside[e.Parent]:
			return nil
		}
		if e.IsContainer() || e.Kind == manifest.File {
			inside[e.ID] = true
		}
		if e.Kind == manifest.Hardlink && !inside[e.Link] {
			p.outside[e.Link] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNoEntry
	}
	p.head = manifest.Header{Format: manifest.Format, Snapshot: snap.ID, PC: snap.PC, Created: snap.Created}
	return p, nil
}

// Write schreibt die Liste im Format des Manifests nach w und liefert die
// Hashes aller Chunks darin, sortiert und ohne Dubletten.
func (p *RestorePlan) Write(ctx context.Context, s *repo.Store, w io.Writer) ([]backup.Hash, error) {
	mw, err := manifest.NewWriter(w, p.head)
	if err != nil {
		return nil, err
	}
	inside := map[uint64]bool{}
	outside := map[uint64]manifest.Entry{}
	moved := map[uint64]uint64{} // Datei außerhalb → Hardlink, der sie jetzt trägt
	var chunks []backup.Hash
	_, err = readSnapshot(ctx, s, p.pc, p.id, func(e manifest.Entry) error {
		if p.outside[e.ID] {
			outside[e.ID] = e
		}
		if p.above[e.ID] {
			return mw.Add(e)
		}
		if e.ID != p.entry && !inside[e.Parent] {
			return nil
		}
		if e.IsContainer() {
			inside[e.ID] = true
		}
		if e.Kind == manifest.Hardlink {
			if f, ok := outside[e.Link]; ok {
				if to, ok := moved[e.Link]; ok {
					e.Link = to
				} else {
					moved[e.Link] = e.ID
					e.Kind, e.Link, e.Size, e.Chunks = manifest.File, 0, f.Size, f.Chunks
					if e.ModTime == 0 {
						e.ModTime = f.ModTime
					}
				}
			}
		}
		chunks = append(chunks, e.Chunks...)
		return mw.Add(e)
	})
	if err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("Liste schreiben: %w", err)
	}
	slices.SortFunc(chunks, compareHash)
	return slices.Clip(slices.Compact(chunks)), nil
}

func compareHash(a, b backup.Hash) int { return bytes.Compare(a[:], b[:]) }

// HasChunk sucht in den Hashes, die Write liefert.
func HasChunk(sorted []backup.Hash, h backup.Hash) bool {
	_, ok := slices.BinarySearchFunc(sorted, h, compareHash)
	return ok
}
