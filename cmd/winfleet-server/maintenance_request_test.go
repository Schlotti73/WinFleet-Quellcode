package main

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TestMaintenanceRequest: Eine Anforderung per Knopf (B4) läuft beim
// nächsten Blick, auch wenn die Aufgabe nicht fällig ist, steht mit dem
// Namen im Audit-Log und verschwindet danach.
func TestMaintenanceRequest(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	loc := time.UTC
	start := time.Date(2026, 12, 20, 3, 1, 0, 0, loc)
	_, code, err := backuprepo.Init(data, filepath.Join(t.TempDir(), "repo"), start)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	// Das Webinterface sieht jeden Schritt und danach keinen mehr.
	var steps []string
	run := &backuprepo.Tracker{}
	run.Changed = func() {
		a, ok := run.Get()
		if ok && a.Began.IsZero() {
			t.Errorf("%s ohne Beginn", a.Step)
		}
		steps = append(steps, a.Step)
	}
	runMaintenance(ctx, data, st, log, start, loc, run)
	if got := strings.Join(steps, " "); got != "open cleanup sample structure health " {
		t.Errorf("Schritte %q", got)
	}
	state, _ := backuprepo.LoadState(data)
	if state[backuprepo.TaskCleanup].Success.IsZero() || state[backuprepo.TaskStructure].Success.IsZero() {
		t.Fatalf("erster Lauf: %+v", state)
	}
	// Jede Aufgabe nennt ihre Dauer, der Durchgang seine ganze Sperrzeit.
	for _, want := range []string{"cleanup", "sample", "structure", "beendet"} {
		if !regexp.MustCompile(`msg="Wartung: ` + want + `".* dauer=[0-9.]+(µs|ms|s)\b`).Match(out.Bytes()) &&
			!regexp.MustCompile(`msg="Wartung: ` + want + `".* dauer=0s`).Match(out.Bytes()) {
			t.Errorf("Log ohne Dauer von %s:\n%s", want, out.String())
		}
	}

	later := start.Add(2 * time.Hour)
	if ok, err := backuprepo.RequestTask(data, backuprepo.TaskCleanup, "d.admin", later); err != nil || !ok {
		t.Fatalf("anfordern: %v %v", ok, err)
	}
	if ok, err := backuprepo.RequestTask(data, backuprepo.TaskCleanup, "e.admin", later); err != nil || ok {
		t.Fatalf("doppelt angefordert: %v %v", ok, err)
	}
	if _, err := backuprepo.RequestTask(data, backuprepo.TaskWfbak, "d.admin", later); err == nil {
		t.Fatal(".wfbak angefordert")
	}
	runMaintenance(ctx, data, st, log, later.Add(time.Minute), loc, nil)
	state, _ = backuprepo.LoadState(data)
	if !state[backuprepo.TaskCleanup].Attempt.Equal(later.Add(time.Minute)) || !state[backuprepo.TaskStructure].Attempt.Equal(start) {
		t.Fatalf("nach der Anforderung: %+v", state)
	}
	if reqs, err := backuprepo.Requests(data); err != nil || len(reqs) != 0 {
		t.Fatalf("Anforderung bleibt: %v %v", reqs, err)
	}
	entries, _ := st.AuditFor(ctx, []string{"backup-repo.cleanup"}, 5)
	if len(entries) != 2 || !strings.Contains(entries[0].Detail, "(angefordert von d.admin)") || strings.Contains(entries[1].Detail, "angefordert") {
		t.Fatalf("Audit-Log: %+v", entries)
	}

	// Eine Anforderung, die nach Beginn des Laufs kam, bleibt stehen.
	if _, err := backuprepo.RequestTask(data, backuprepo.TaskSample, "d.admin", later.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := backuprepo.ClearRequest(data, backuprepo.TaskSample, later); err != nil {
		t.Fatal(err)
	}
	if reqs, _ := backuprepo.Requests(data); len(reqs) != 1 {
		t.Fatalf("neuere Anforderung entfernt: %v", reqs)
	}
}
