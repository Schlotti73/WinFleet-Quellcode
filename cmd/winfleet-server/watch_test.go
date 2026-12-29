package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Nur Änderungen anderer Verbindungen wecken die Seiten, nicht die eigenen
// (jeder Heartbeat schreibt).
func TestWatchStore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "winfleet.db")
	own, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	other, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	woke := make(chan struct{}, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchStore(ctx, own, 10*time.Millisecond, func() { woke <- struct{}{} })
	}()
	defer func() { cancel(); <-done }()
	time.Sleep(50 * time.Millisecond)
	if _, err := own.CreateGroup(ctx, store.Actor{User: "web"}, "Eigene", time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-woke:
		t.Fatal("eigene Änderung gemeldet")
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := other.CreateGroup(ctx, store.Actor{User: "cli"}, "Fremde", time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("fremde Änderung nicht gemeldet")
	}
}
