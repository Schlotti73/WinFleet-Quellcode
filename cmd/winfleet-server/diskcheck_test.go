package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
)

// TestDiskCheck: Die Festplatten kommen einmal je Termin dran, auf Knopf
// sofort und nach einem Fehlschlag stündlich, auch ohne Repository.
func TestDiskCheck(t *testing.T) {
	data := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	runs, fail := 0, error(nil)
	run := func(at time.Time) int {
		t.Helper()
		before := runs
		runDiskCheck(context.Background(), data, log, at, time.UTC, func(context.Context, string, time.Time) (string, error) {
			runs++
			return "ok", fail
		})
		return runs - before
	}
	start := time.Date(2026, 12, 20, 3, 1, 0, 0, time.UTC)
	if run(start) != 1 || run(start.Add(5*time.Minute)) != 0 {
		t.Fatal("nicht einmal je Termin")
	}
	later := start.Add(2 * time.Hour)
	if ok, err := backuprepo.RequestTask(data, backuprepo.TaskDisks, "d.admin", later); err != nil || !ok {
		t.Fatalf("anfordern: %v %v", ok, err)
	}
	if run(later) != 1 || run(later.Add(5*time.Minute)) != 0 {
		t.Fatal("Anforderung nicht genau einmal")
	}
	fail = errors.New("kaputt")
	next := start.Add(24 * time.Hour)
	if run(next) != 1 || run(next.Add(5*time.Minute)) != 0 || run(next.Add(time.Hour)) != 1 {
		t.Fatal("Fehlschlag nicht stündlich wiederholt")
	}
	state, err := backuprepo.LoadState(data)
	if err != nil || state[backuprepo.TaskDisks].Error != "kaputt" || !state[backuprepo.TaskDisks].Success.Equal(later) {
		t.Fatalf("Stand: %+v %v", state, err)
	}
	ps := backuprepo.Problems(data, next.Add(25*time.Hour), func(id string) string { return id })
	if len(ps) != 1 || ps[0].Key != "task.disks" {
		t.Fatalf("Befunde: %+v", ps)
	}
}
