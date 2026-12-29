package wu

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestStatusStoreDelivery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "updates.json")
	s, err := OpenStatus(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	if !s.Due(now, time.Hour) {
		t.Error("ohne Stand nicht fällig")
	}
	var sent []protocol.UpdateStatus
	var fail error
	send := func(_ context.Context, st protocol.UpdateStatus) error {
		if fail == nil {
			sent = append(sent, st)
		}
		return fail
	}
	bad := errors.New("400")
	permanent := func(err error) bool { return errors.Is(err, bad) }
	ctx := context.Background()

	if err := s.Found([]protocol.PendingUpdate{{ID: "KB5072033", KBs: []string{"KB5072033"}, Title: "x"}}, now); err != nil {
		t.Fatal(err)
	}
	fail = errors.New("404") // älterer Server
	s.Flush(ctx, send, permanent)
	fail = nil
	if s, err = OpenStatus(path, nil); err != nil {
		t.Fatal(err)
	}
	s.Flush(ctx, send, permanent)
	s.Flush(ctx, send, permanent)
	if len(sent) != 1 || len(sent[0].Updates) != 1 {
		t.Fatalf("nach dem Neustart geliefert: %+v", sent)
	}
	if s.Due(now.Add(23*time.Hour), time.Hour) || !s.Due(now.Add(24*time.Hour), time.Hour) || !s.Due(now.Add(-2*time.Hour), time.Hour) {
		t.Error("Fälligkeit falsch")
	}

	s.Failed("timeout", "zu\nlang", now.Add(24*time.Hour))
	fail = bad
	s.Flush(ctx, send, permanent)
	fail = nil
	s.Flush(ctx, send, permanent)
	if len(sent) != 1 {
		t.Error("abgelehnter Stand erneut gesendet")
	}
	// Zurückgestellte Uhr: Der Stand bleibt gültig.
	if err := s.Failed("timeout", "", now.Add(-time.Hour)); err != nil {
		t.Error(err)
	}

	os.WriteFile(path, []byte("{kaputt"), 0o600)
	if s, err = OpenStatus(path, nil); err != nil || !s.Current().TriedAt.IsZero() {
		t.Errorf("kaputte Datei: %v %+v", err, s.Current())
	}
}
