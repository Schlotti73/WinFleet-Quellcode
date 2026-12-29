package inventory

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func inv(at time.Time, ids ...string) protocol.Inventory {
	i := protocol.Inventory{CollectedAt: at}
	for _, id := range ids {
		i.Packages = append(i.Packages, protocol.InventoryPackage{ID: id, Source: "winget", InstalledVersion: "1.0"})
	}
	return i
}

func TestStoreDeliversLatestOnceAndSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "inventory.json")
	s, err := Open(path, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 26, 8, 0, 0, 0, time.UTC)
	if !s.Due(t0) {
		t.Error("ohne Stand nicht fällig")
	}
	down := errors.New("Server weg")
	var sent []protocol.Inventory
	send := func(_ context.Context, i protocol.Inventory) error {
		if down != nil {
			return down
		}
		sent = append(sent, i)
		return nil
	}
	if err := s.Update(inv(t0, "A.A")); err != nil {
		t.Fatal(err)
	}
	s.Flush(context.Background(), send, nil)
	if err := s.Update(inv(t0.Add(time.Hour), "A.A", "B.B")); err != nil {
		t.Fatal(err)
	}
	// Älterer Stand ersetzt den neueren nicht.
	if err := s.Update(inv(t0.Add(time.Minute), "C.C")); err != nil {
		t.Fatal(err)
	}

	// Neustart des Agents bei weiter fehlendem Server.
	s, err = Open(path, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if !s.CollectedAt().Equal(t0.Add(time.Hour)) {
		t.Fatalf("Stand nach Neustart %v", s.CollectedAt())
	}
	down = nil
	s.Flush(context.Background(), send, nil)
	s.Flush(context.Background(), send, nil)
	if len(sent) != 1 || len(sent[0].Packages) != 2 {
		t.Fatalf("geliefert: %+v", sent)
	}
	s, _ = Open(path, quiet)
	s.Flush(context.Background(), send, nil)
	if len(sent) != 1 {
		t.Error("gelieferter Stand nach Neustart erneut gesendet")
	}
	if s.Due(t0.Add(2*time.Hour)) || !s.Due(t0.Add(25*time.Hour)) {
		t.Error("Fälligkeit falsch")
	}
	// Uhr springt zurück: ein Stand aus der Zukunft gilt als fällig.
	if !s.Due(t0.Add(-3 * time.Hour)) {
		t.Error("Stand aus der Zukunft nicht fällig")
	}
}

func TestStorePermanentErrorDropsAndBrokenFileIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.json")
	s, _ := Open(path, quiet)
	s.Update(inv(time.Now(), "A.A"))
	calls := 0
	bad := errors.New("400")
	s.Flush(context.Background(), func(context.Context, protocol.Inventory) error { calls++; return bad },
		func(err error) bool { return errors.Is(err, bad) })
	s.Flush(context.Background(), func(context.Context, protocol.Inventory) error { calls++; return nil }, nil)
	if calls != 1 {
		t.Errorf("%d Sendeversuche nach endgültigem Fehler", calls)
	}

	os.WriteFile(path, []byte("{kaputt"), 0o600)
	s, err := Open(path, quiet)
	if err != nil || !s.CollectedAt().IsZero() {
		t.Errorf("kaputte Datei: %v %v", err, s.CollectedAt())
	}
	if err := s.Update(protocol.Inventory{}); err == nil {
		t.Error("Inventar ohne Zeit angenommen")
	}
}

// Rücksprung des Servers: Lehnt er die Felder ab 0.10.2 ab, geht das
// Inventar ohne sie hinaus, das nächste wieder mit ihnen.
func TestFlushFallsBackToBasic(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "inventory.json"), quiet)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	full := inv(t0, "A.A")
	full.Packages[0].Size, full.Packages[0].SizeFrom, full.Packages[0].Removal = 5, protocol.SizeInstaller, protocol.RemovalOK
	reject := errors.New("400")
	old := true
	var got []protocol.Inventory
	send := func(_ context.Context, i protocol.Inventory) error {
		got = append(got, i)
		if old && i.Packages[0].Size != 0 {
			return reject
		}
		return nil
	}
	permanent := func(err error) bool { return errors.Is(err, reject) }
	if err := s.Update(full); err != nil {
		t.Fatal(err)
	}
	s.Flush(context.Background(), send, permanent)
	s.Flush(context.Background(), send, permanent)
	if len(got) != 2 || got[1].Packages[0] != inv(t0, "A.A").Packages[0] {
		t.Fatalf("gesendet %+v", got)
	}
	old, got = false, nil
	full.CollectedAt = t0.Add(time.Hour)
	if err := s.Update(full); err != nil {
		t.Fatal(err)
	}
	s.Flush(context.Background(), send, permanent)
	if len(got) != 1 || got[0].Packages[0].Size != 5 {
		t.Fatalf("nach dem Update des Servers %+v", got)
	}
	// Ohne neue Felder kein zweiter Versuch.
	old, got = true, nil
	if err := s.Update(inv(t0.Add(2*time.Hour), "A.A")); err != nil {
		t.Fatal(err)
	}
	s.Flush(context.Background(), func(_ context.Context, i protocol.Inventory) error { got = append(got, i); return reject }, permanent)
	if len(got) != 1 {
		t.Fatalf("%d Versuche ohne neue Felder", len(got))
	}
}
