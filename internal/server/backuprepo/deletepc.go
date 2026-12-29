package backuprepo

import (
	"context"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// PCSnapshots fasst die Stände eines PCs zusammen.
type PCSnapshots struct {
	IDs    []backup.ID
	Size   int64     // Daten in allen Ständen
	Newest time.Time // jüngster Stand
}

// SnapshotsOf liefert die Stände eines PCs (ohne die in der Karenz).
func SnapshotsOf(ctx context.Context, s *repo.Store, pc backup.ID) (PCSnapshots, error) {
	var out PCSnapshots
	snaps, err := s.Index.Snapshots(ctx, pc)
	if err != nil || len(snaps) == 0 {
		return out, err
	}
	for _, sn := range snaps {
		out.IDs = append(out.IDs, sn.ID)
		out.Size += sn.Size
	}
	out.Newest = snaps[len(snaps)-1].Created
	return out, nil
}

// DeletePC verschiebt alle Stände eines PCs in die Karenz (I19). Ob der PC
// gesperrt oder gelöscht ist und die Bestätigung stimmt, prüft der
// Aufrufer; ebenso nimmt er vorher die Sperre der Wartung.
func DeletePC(ctx context.Context, s *repo.Store, pc backup.ID, now time.Time) (PCSnapshots, error) {
	snaps, err := SnapshotsOf(ctx, s, pc)
	if err != nil || len(snaps.IDs) == 0 {
		return snaps, err
	}
	return snaps, s.DeleteSnapshots(ctx, snaps.IDs, now)
}
