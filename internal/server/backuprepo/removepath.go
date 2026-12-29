package backuprepo

import (
	"context"
	"errors"
	"fmt"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// PathRemoval fasst zusammen, was RemovePath aus den Ständen eines PCs
// genommen hat.
type PathRemoval struct {
	Snapshots int   // Stände, die den Pfad enthielten
	Total     int   // alle Stände des PCs
	Files     int64 // Dateien mit Inhalt, über alle Stände gezählt
	Bytes     int64 // ihre Größe, über alle Stände gezählt
}

// RemovePath entfernt einen Pfad samt allem darunter aus allen Ständen
// eines PCs (I20), nicht aus denen in der Karenz. Stände ohne den Pfad
// bleiben unverändert. Die Sperre der Wartung nimmt der Aufrufer. Bricht es
// mittendrin ab, sind die bis dahin bearbeiteten Stände schon ohne den
// Pfad; ein erneuter Aufruf macht den Rest.
func RemovePath(ctx context.Context, s *repo.Store, pc backup.ID, path string) (PathRemoval, error) {
	var out PathRemoval
	snaps, err := SnapshotsOf(ctx, s, pc)
	if err != nil {
		return out, err
	}
	out.Total = len(snaps.IDs)
	for _, id := range snaps.IDs {
		st, err := s.RemovePath(ctx, id, path)
		if errors.Is(err, repo.ErrPathNotFound) {
			continue
		}
		if err != nil {
			return out, fmt.Errorf("Stand %s: %w", id, err)
		}
		out.Snapshots++
		out.Files += st.Files
		out.Bytes += st.Bytes
	}
	return out, nil
}

// Undelete holt einen Stand aus der Karenz zurück und entfernt danach die
// Pfade, die removed für seinen PC nennt, erneut (I20): Sonst käme ein
// entfernter Pfad mit dem Stand zurück. Liefert den Stand und die Zahl der
// Pfade, die er noch enthielt. Die Sperre nimmt der Aufrufer.
func Undelete(ctx context.Context, s *repo.Store, id backup.ID, removed func(pc backup.ID) ([]string, error)) (repo.Snapshot, int, error) {
	snap, err := s.UndeleteSnapshot(ctx, id)
	if err != nil {
		return snap, 0, err
	}
	paths, err := removed(snap.PC)
	if err != nil {
		return snap, 0, fmt.Errorf("entfernte Pfade von PC %s: %w", snap.PC, err)
	}
	n := 0
	for _, p := range paths {
		_, err := s.RemovePath(ctx, snap.ID, p)
		if errors.Is(err, repo.ErrPathNotFound) {
			continue
		}
		if err != nil {
			return snap, n, fmt.Errorf("Pfad %s erneut entfernen: %w", p, err)
		}
		n++
	}
	return snap, n, nil
}
