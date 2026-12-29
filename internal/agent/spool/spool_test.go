package spool

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func result(status protocol.AckStatus) protocol.Result {
	now := time.Now().UTC()
	return protocol.Result{CommandID: protocol.NewID(), Status: status, StartedAt: now, FinishedAt: now}
}

func TestPutKeepsFirst(t *testing.T) {
	s, _ := Open(t.TempDir(), 10, 1<<20, quiet)
	r := result(protocol.AckDone)
	s.Put(r)
	r2 := r
	r2.Status = protocol.AckFailed
	s.Put(r2)
	list, _ := s.List()
	if len(list) != 1 || list[0].Status != protocol.AckDone {
		t.Fatalf("%+v", list)
	}
}

func TestLimitDropsOldest(t *testing.T) {
	s, _ := Open(t.TempDir(), 3, 1<<20, quiet)
	var ids []string
	for range 5 {
		r := result(protocol.AckDone)
		ids = append(ids, r.CommandID)
		if err := s.Put(r); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond) // Änderungszeit unterscheidbar
	}
	list, _ := s.List()
	if len(list) != 3 || list[0].CommandID != ids[2] || list[2].CommandID != ids[4] {
		t.Fatalf("falsche Einträge behalten: %v", list)
	}
}

func TestFlush(t *testing.T) {
	s, _ := Open(t.TempDir(), 10, 1<<20, quiet)
	a, b, c := result(protocol.AckDone), result(protocol.AckFailed), result(protocol.AckDone)
	for _, r := range []protocol.Result{a, b, c} {
		s.Put(r)
		time.Sleep(15 * time.Millisecond)
	}
	errRejected := errors.New("abgelehnt")
	calls := 0
	send := func(_ context.Context, r protocol.Result) error {
		calls++
		switch r.CommandID {
		case b.CommandID:
			return errRejected
		case c.CommandID:
			return errors.New("Server weg")
		}
		return nil
	}
	s.Flush(context.Background(), send, func(err error) bool { return err == errRejected })
	list, _ := s.List()
	if len(list) != 1 || list[0].CommandID != c.CommandID {
		t.Fatalf("nach Flush: %v", list)
	}
}

func TestBrokenFileDropped(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 10, 1<<20, quiet)
	os.WriteFile(dir+"/"+protocol.NewID()+".json", []byte("{kaputt"), 0o600)
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("%v %v", list, err)
	}
}
