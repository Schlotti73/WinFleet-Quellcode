package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// TestMaintenanceRetry: Ohne Repository passiert nichts; eine
// fehlgeschlagene .wfbak landet im Stand und im Audit-Log und wird erst
// nach einer Stunde erneut versucht.
func TestMaintenanceRetry(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	loc := time.UTC
	start := time.Date(2026, 12, 20, 3, 1, 0, 0, loc)

	runMaintenance(ctx, data, st, log, start, loc, nil)
	state, err := backuprepo.LoadState(data)
	if err != nil || len(state) != 0 {
		t.Fatalf("ohne Zeitplan und Repository: %v %v", state, err)
	}

	// Im Test liegt alles auf einem Volume: Das Ziel wird abgelehnt (I3).
	s := backuprepo.Schedule{At: "03:00", Keep: 3, WfbakDir: filepath.Join(t.TempDir(), "wfbak")}
	if err := backuprepo.SaveSchedule(data, s); err != nil {
		t.Fatal(err)
	}
	attempts := func(now time.Time) backuprepo.TaskState {
		t.Helper()
		runMaintenance(ctx, data, st, log, now, loc, nil)
		state, err := backuprepo.LoadState(data)
		if err != nil {
			t.Fatal(err)
		}
		return state[backuprepo.TaskWfbak]
	}
	ts := attempts(start)
	if ts.Error == "" || !ts.Attempt.Equal(start) || !ts.Success.IsZero() {
		t.Fatalf("Fehlschlag nicht vermerkt: %+v", ts)
	}
	if ts = attempts(start.Add(10 * time.Minute)); !ts.Attempt.Equal(start) {
		t.Fatalf("nach 10 Minuten erneut versucht: %+v", ts)
	}
	if ts = attempts(start.Add(time.Hour)); !ts.Attempt.Equal(start.Add(time.Hour)) {
		t.Fatalf("nach einer Stunde nicht erneut versucht: %+v", ts)
	}
	entries, err := st.Audit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == "server.backup-failed" && e.Actor == "dienst" && strings.Contains(e.Detail, "fehlgeschlagen") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d Einträge im Audit-Log, erwartet 2: %+v", n, entries)
	}
}

// TestNotify: Ohne Einrichtung keine Mail; eine überfällige .wfbak löst
// genau eine Mail aus, ihre Behebung eine zweite, beide im Audit-Log.
func TestNotify(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	start := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var got []notify.Mail
	send := func(_ context.Context, c notify.Config, pass []byte, m notify.Mail, _ time.Time) error {
		if string(pass) != "geheim" {
			t.Errorf("Passwort %q", pass)
		}
		got = append(got, m)
		return nil
	}
	if err := backuprepo.SaveSchedule(data, backuprepo.Schedule{At: "03:00", Keep: 3, WfbakDir: `E:\wfbak`}); err != nil {
		t.Fatal(err)
	}
	ts := backuprepo.TaskState{}
	ts.Record(start, "", errors.New("Ziel fehlt"))
	if err := backuprepo.SaveState(data, map[string]backuprepo.TaskState{backuprepo.TaskWfbak: ts}); err != nil {
		t.Fatal(err)
	}
	late := start.Add(3 * 24 * time.Hour)
	runNotify(ctx, data, st, log, "https://server:8444", late, send)
	if len(got) != 0 {
		t.Fatalf("ohne Einrichtung: %+v", got)
	}

	c := notify.Config{Server: "smtp.example.de:587", Security: notify.SecStartTLS, User: "u", From: "winfleet@example.de", To: []string{"admin@example.de"}}
	if err := notify.SaveConfig(data, c, []byte("geheim")); err != nil {
		t.Fatal(err)
	}
	runNotify(ctx, data, st, log, "https://server:8444", late, send)
	runNotify(ctx, data, st, log, "https://server:8444", late.Add(5*time.Minute), send)
	if len(got) != 1 || !strings.Contains(got[0].Subject, ".wfbak") || !strings.Contains(got[0].Body, "https://server:8444") {
		t.Fatalf("Mail: %+v", got)
	}
	ts.Record(late.Add(time.Hour), "ok", nil)
	if err := backuprepo.SaveState(data, map[string]backuprepo.TaskState{backuprepo.TaskWfbak: ts}); err != nil {
		t.Fatal(err)
	}
	runNotify(ctx, data, st, log, "https://server:8444", late.Add(time.Hour), send)
	if len(got) != 2 || !strings.Contains(got[1].Subject, "behoben") {
		t.Fatalf("behoben: %+v", got)
	}
	entries, err := st.Audit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == "notify.mail" && e.Actor == "dienst" && e.Target == "admin@example.de" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d Mails im Audit-Log: %+v", n, entries)
	}
}

// TestDailyReleaseCleanup: einmal nach dem Start, dann einmal je Termin;
// während einer Installation oder eines Tauschs erst später.
func TestDailyReleaseCleanup(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	run := func(last, now time.Time) time.Time {
		return dailyReleaseCleanup(ctx, data, st, log, last, now, time.UTC)
	}
	unlock, err := lockInstall(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := run(time.Time{}, now); !got.IsZero() {
		t.Fatalf("während einer Installation erledigt: %v", got)
	}
	unlock()
	s := update.Swap{From: "0.9.90", To: "0.9.91", Phase: update.PhaseRunning, Started: now}
	if err := update.SaveSwap(data, s); err != nil {
		t.Fatal(err)
	}
	if got := run(time.Time{}, now.Add(time.Minute)); !got.IsZero() {
		t.Fatalf("während eines Tauschs erledigt: %v", got)
	}
	s.Phase = update.PhaseDone
	if err := update.SaveSwap(data, s); err != nil {
		t.Fatal(err)
	}
	slot := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	if got := run(time.Time{}, now); !got.Equal(slot) {
		t.Fatalf("nach dem Start: %v", got)
	}
	if got := run(slot, now.Add(24*time.Hour)); !got.Equal(slot.AddDate(0, 0, 1)) {
		t.Fatalf("am nächsten Tag: %v", got)
	}
}
