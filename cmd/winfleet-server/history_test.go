package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TestRecordHistory: Ohne health.json kein Messpunkt; ein neuer Stand
// desselben Tages ersetzt den Messpunkt, ein Stand am nächsten Tag kommt
// dazu. Der Tag zählt in der Ortszeit.
func TestRecordHistory(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	loc := time.FixedZone("MEZ", 3600)

	recordHistory(ctx, data, st, log, loc)
	if h, err := st.StorageHistory(ctx, false); err != nil || len(h) != 0 {
		t.Fatalf("ohne health.json: %+v %v", h, err)
	}

	var pc backup.ID
	pc[0] = 0xab
	write := func(at time.Time, stored int64) {
		t.Helper()
		h := backuprepo.Health{At: at, Packs: 4, Stats: repo.Stats{Snapshots: 3, Logical: 900, Unique: 300, Stored: stored,
			PCs: []repo.PCStats{{PC: pc, Snapshots: 3, Logical: 900, Own: stored, Shared: 0}}}}
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(data, filepath.FromSlash(backuprepo.HealthFile))
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// 23:30 UTC ist in MEZ schon der 20.
	first := time.Date(2026, 12, 19, 23, 30, 0, 123456789, time.UTC)
	write(first, 200)
	recordHistory(ctx, data, st, log, loc)
	recordHistory(ctx, data, st, log, loc)
	write(first.Add(2*time.Hour), 210)
	recordHistory(ctx, data, st, log, loc)
	write(first.Add(26*time.Hour), 250)
	recordHistory(ctx, data, st, log, loc)

	h, err := st.StorageHistory(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].Day != "2026-12-20" || h[1].Day != "2026-12-21" {
		t.Fatalf("Tage: %+v", h)
	}
	if h[0].Stored != 210 || h[0].Logical != 900 || h[0].Packs != 4 || h[0].Used != 0 || len(h[0].PCs) != 1 || h[0].PCs[0].PC != pc.String() || h[0].PCs[0].Own != 210 {
		t.Fatalf("Messpunkt: %+v", h[0])
	}
	if h[1].Stored != 250 {
		t.Fatalf("nächster Tag: %+v", h[1])
	}
}
