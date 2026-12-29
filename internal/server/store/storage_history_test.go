package store

import (
	"context"
	"testing"
	"time"
)

// TestStorageHistory: Ein späterer Stand desselben Tages ersetzt den
// Messpunkt samt seiner Werte je PC; die Liste ist nach Tagen sortiert.
func TestStorageHistory(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Date(2026, 12, 19, 3, 10, 0, 0, time.UTC)

	if got, err := s.StoragePointAt(ctx, "2026-12-19"); err != nil || !got.IsZero() {
		t.Fatalf("ohne Messpunkt: %v %v", got, err)
	}
	p := StoragePoint{Day: "2026-12-19", At: at, Snapshots: 2, Logical: 100, Unique: 40, Stored: 30, Packs: 3, Used: 500, Total: 1000,
		PCs: []StoragePointPC{{PC: "aa", Snapshots: 1, Logical: 60, Own: 10, Shared: 20}, {PC: "bb", Snapshots: 1, Logical: 40, Own: 0, Shared: 20}}}
	if err := s.SaveStoragePoint(ctx, p); err != nil {
		t.Fatal(err)
	}
	earlier := StoragePoint{Day: "2026-12-18", At: at.Add(-24 * time.Hour), Stored: 20, PCs: []StoragePointPC{{PC: "aa", Own: 5}}}
	if err := s.SaveStoragePoint(ctx, earlier); err != nil {
		t.Fatal(err)
	}
	later := p
	later.At, later.Stored, later.PCs = at.Add(5*time.Hour), 35, []StoragePointPC{{PC: "aa", Own: 12}}
	if err := s.SaveStoragePoint(ctx, later); err != nil {
		t.Fatal(err)
	}
	if got, err := s.StoragePointAt(ctx, "2026-12-19"); err != nil || !got.Equal(later.At) {
		t.Fatalf("Stand: %v %v", got, err)
	}

	h, err := s.StorageHistory(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].Day != "2026-12-18" || h[1].Day != "2026-12-19" {
		t.Fatalf("Reihenfolge: %+v", h)
	}
	if h[1].Stored != 35 || h[1].Logical != 100 || h[1].Total != 1000 || len(h[1].PCs) != 1 || h[1].PCs[0].Own != 12 {
		t.Fatalf("ersetzt: %+v", h[1])
	}
	if len(h[0].PCs) != 1 || h[0].PCs[0].Own != 5 {
		t.Fatalf("Vortag: %+v", h[0])
	}
	h, err = s.StorageHistory(ctx, false)
	if err != nil || len(h) != 2 || h[1].PCs != nil {
		t.Fatalf("ohne PCs: %+v %v", h, err)
	}
}
