package backuprepo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// ExtractReport fasst ein Auspacken zusammen.
type ExtractReport struct {
	Dirs, Files int
	Bytes       int64
	Renamed     []string // Namen, die unter Windows nicht gehen, mit dem neuen
	Skipped     []string // Verknüpfungen und Hardlinks ohne Ziel im Ordner
}

// ErrTargetNotEmpty: Auspacken überschreibt nichts.
var ErrTargetNotEmpty = errors.New("Zielordner ist nicht leer")

// Extract packt den Eintrag root (0: den ganzen Stand) mit allem darunter
// nach target aus, etwa für winfleet-restore (S14). target muss fehlen oder
// leer sein. Jeder Chunk wird beim Lesen gegen seinen Hash geprüft, jede
// Datei gegen ihre Größe. Verknüpfungen werden nicht angelegt, nur genannt.
func Extract(ctx context.Context, s *repo.Store, pc, id backup.ID, root uint64, target string) (ExtractReport, error) {
	var rep ExtractReport
	if ents, err := os.ReadDir(target); err == nil && len(ents) > 0 {
		return rep, fmt.Errorf("%w: %s", ErrTargetNotEmpty, target)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return rep, err
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		return rep, err
	}
	dirs := map[uint64]string{root: target}
	written := map[uint64]string{} // Datei-ID → geschriebene Datei, für Hardlinks
	type stamp struct {
		path string
		t    time.Time
	}
	var dirTimes []stamp
	visit := func(it Item) error {
		parent, ok := dirs[it.Parent]
		if !ok {
			return nil
		}
		name := it.Name
		if it.Kind == manifest.Volume {
			name = strings.TrimSuffix(VolumeName(it.Entry), ":")
		}
		safe := manifest.SafeName(name)
		if safe != name {
			rep.Renamed = append(rep.Renamed, it.Path+" → "+safe)
		}
		dst := filepath.Join(parent, safe)
		switch {
		case it.IsContainer():
			if err := os.Mkdir(dst, 0o700); err != nil {
				return err
			}
			dirs[it.ID] = dst
			rep.Dirs++
			if it.ModTime != 0 {
				dirTimes = append(dirTimes, stamp{dst, time.Unix(0, it.ModTime)})
			}
			return nil
		case it.Kind == manifest.Hardlink:
			if src, ok := written[it.Link]; ok {
				if err := os.Link(src, dst); err == nil {
					rep.Files++
					return nil
				}
			}
			if it.Missing {
				rep.Skipped = append(rep.Skipped, it.Path+": Hardlink auf eine Datei außerhalb, nicht enthalten")
				return nil
			}
		case it.Kind != manifest.File:
			rep.Skipped = append(rep.Skipped, fmt.Sprintf("%s: Verknüpfung auf %s, nicht angelegt", it.Path, it.Target))
			return nil
		}
		n, err := extractFile(ctx, s, dst, it)
		if err != nil {
			return fmt.Errorf("%s: %w", it.Path, err)
		}
		if it.Kind == manifest.File {
			written[it.ID] = dst
		}
		rep.Files++
		rep.Bytes += n
		return nil
	}
	var err error
	if root == 0 {
		err = walkAll(ctx, s, pc, id, visit)
	} else {
		err = Walk(ctx, s, pc, id, root, visit)
	}
	if err != nil {
		return rep, err
	}
	// Ordnerzeiten zuletzt, weil jede Datei darin sie ändert; innen zuerst.
	for i := len(dirTimes) - 1; i >= 0; i-- {
		os.Chtimes(dirTimes[i].path, dirTimes[i].t, dirTimes[i].t)
	}
	return rep, nil
}

// walkAll geht den ganzen Stand durch, Volumes eingeschlossen.
func walkAll(ctx context.Context, s *repo.Store, pc, id backup.ID, fn func(Item) error) error {
	nodes := map[uint64]node{}
	fs := files{}
	_, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.IsContainer() {
			nodes[e.ID] = node{parent: e.Parent, e: e}
		}
		fs.note(e)
		found := fs.resolve(&e)
		return fn(Item{Entry: e, Path: pathOf(append(chain(nodes, e.Parent), e)), Missing: !found})
	})
	return err
}

// ExtractFile schreibt eine Datei des Stands nach dst; dst darf es noch nicht
// geben. Geprüft wird wie bei Extract.
func ExtractFile(ctx context.Context, s *repo.Store, dst string, it Item) (int64, error) {
	return extractFile(ctx, s, dst, it)
}

func extractFile(ctx context.Context, s *repo.Store, dst string, it Item) (int64, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, s.Open(ctx, it.Chunks))
	if err == nil && n != it.Size {
		err = fmt.Errorf("%d statt %d Byte", n, it.Size)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if it.ModTime != 0 {
		t := time.Unix(0, it.ModTime)
		os.Chtimes(dst, t, t)
	}
	return n, nil
}
