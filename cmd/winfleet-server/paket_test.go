package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

func TestUpdateProblems(t *testing.T) {
	data := t.TempDir()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	if p := updateProblems(data, "0.9.16", now); len(p) != 0 {
		t.Fatalf("ohne Stand: %+v", p)
	}
	ch := release.Channel{Version: "0.9.17", File: release.PackageFile("0.9.17")}
	putPackage(t, data, ch.File)
	update.SaveStatus(data, update.Status{Available: &ch, Warning: "Kanaldatei älter"})
	update.SaveSwap(data, update.Swap{From: "0.9.15", To: "0.9.16", Phase: update.PhaseRolledBack, Reason: "keine Bereitmeldung", Finished: now.Add(-time.Hour)})
	p := updateProblems(data, "0.9.16", now)
	keys := []string{}
	for _, x := range p {
		keys = append(keys, x.Key)
	}
	if got := strings.Join(keys, " "); got != "update.available:0.9.17 update.warning update.swap:0.9.16" {
		t.Fatalf("Befunde: %s", got)
	}
	// Installiert, Tausch alt: nur noch die Warnung.
	if p := updateProblems(data, "0.9.17", now.Add(8*24*time.Hour)); len(p) != 1 || p[0].Key != "update.warning" {
		t.Fatalf("danach: %+v", p)
	}
}

// Der Hilfsprozess setzt „fertig“ erst nach der Bereitmeldung; reportSwap
// wartet darauf und trägt update.done genau einmal ein.
func TestReportSwapWaitsForHelper(t *testing.T) {
	published := 0
	publish := func() { published++ }
	data := t.TempDir()
	st, err := createStore(data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := update.Swap{From: "0.9.90", To: Version, Actor: "cli", Phase: update.PhaseRunning, Started: time.Now().UTC()}
	if err := update.SaveSwap(data, s); err != nil {
		t.Fatal(err)
	}
	// Läuft der Tausch bis zum Ende der Wartezeit, wird nichts eingetragen.
	if reportSwap(ctx, data, st, log, 5*time.Millisecond, 30*time.Millisecond, publish) {
		t.Fatal("laufender Tausch gilt als gelungenes Update")
	}
	if n := countAudit(t, st, "update.done"); n != 0 {
		t.Fatalf("update.done bei laufendem Tausch: %d", n)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		s.Phase, s.Finished = update.PhaseDone, time.Now().UTC()
		if err := update.SaveSwap(data, s); err != nil {
			t.Errorf("Stand speichern: %v", err)
		}
	}()
	if !reportSwap(ctx, data, st, log, 5*time.Millisecond, 5*time.Second, publish) {
		t.Fatal("gelungenes Update nicht gemeldet")
	}
	if published != 1 {
		t.Errorf("offene Seiten %d-mal geweckt, erwartet einmal", published)
	}
	if n := countAudit(t, st, "update.done"); n != 1 {
		t.Fatalf("update.done: %d Einträge", n)
	}
	if got, _ := update.LoadSwap(data); got == nil || !got.Reported {
		t.Fatalf("Stand nicht als gemeldet markiert: %+v", got)
	}
	if reportSwap(ctx, data, st, log, 5*time.Millisecond, time.Second, publish) {
		t.Fatal("dasselbe Update zweimal gemeldet")
	}
	if n := countAudit(t, st, "update.done"); n != 1 {
		t.Fatalf("zweimal gemeldet: %d", n)
	}
	// Rücksprung, Fehlschlag und „paket zurueck“ sind kein Update.
	for _, s := range []update.Swap{
		{Phase: update.PhaseRolledBack}, {Phase: update.PhaseFailed}, {Phase: update.PhaseDone, Manual: true},
	} {
		s.From, s.To, s.Started = "0.9.90", "0.9.91", time.Now().UTC()
		if err := update.SaveSwap(data, s); err != nil {
			t.Fatal(err)
		}
		if reportSwap(ctx, data, st, log, 5*time.Millisecond, time.Second, publish) {
			t.Errorf("%s (von Hand: %v) gilt als gelungenes Update", s.Phase, s.Manual)
		}
	}
}

// Meldet der Dienst einen fertigen Tausch, während schon die nächste
// Installation läuft, darf er weder ihren entpackten Ordner löschen noch
// ihren Tausch überschreiben (VM-Probe H3, 2026-12-21).
func TestReportSwapLeavesRunningInstall(t *testing.T) {
	data := t.TempDir()
	st, err := createStore(data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	defer func(p time.Duration) { swapPoll = p }(swapPoll)
	swapPoll = 5 * time.Millisecond
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	old := update.Swap{From: "0.9.90", To: "0.9.91", Actor: "cli", Phase: update.PhaseDone, Started: time.Now().UTC().Add(-time.Minute)}
	if err := update.SaveSwap(data, old); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockInstall(data)
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(update.Dir(data), "0.9.92")
	if err := os.MkdirAll(next, 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		reportSwap(ctx, data, st, log, 5*time.Millisecond, time.Second, func() {})
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(next); err != nil {
		t.Fatalf("Ordner der laufenden Installation gelöscht: %v", err)
	}
	neu := update.Swap{From: "0.9.91", To: "0.9.92", Actor: "cli", Phase: update.PhaseRunning, Started: time.Now().UTC()}
	if err := update.SaveSwap(data, neu); err != nil {
		t.Fatal(err)
	}
	unlock()
	<-done
	if n := countAudit(t, st, "update.done"); n != 1 {
		t.Fatalf("update.done: %d Einträge", n)
	}
	if _, err := os.Stat(next); err != nil {
		t.Fatalf("Ordner der neuen Installation gelöscht: %v", err)
	}
	if got, _ := update.LoadSwap(data); got == nil || got.To != "0.9.92" || got.Reported {
		t.Fatalf("neuer Tausch überschrieben: %+v", got)
	}
}

func countAudit(t *testing.T, st *store.Store, action string) int {
	t.Helper()
	list, err := st.Audit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range list {
		if e.Action == action {
			n++
		}
	}
	return n
}

func putPackage(t *testing.T, data, name string) {
	t.Helper()
	if err := os.MkdirAll(update.Dir(data), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(update.Dir(data), name), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Nach dem Update bleibt nur ein noch neueres Paket; während einer Suche
// bleibt alles liegen.
func TestCleanupPackages(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "0.9.17"
	data := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	old, next := release.PackageFile("0.9.17"), release.PackageFile("0.9.18")
	putPackage(t, data, old)
	putPackage(t, data, next)
	there := func(name string) bool {
		_, err := os.Stat(filepath.Join(update.Dir(data), name))
		return err == nil
	}
	if err := update.SaveStatus(data, update.Status{Available: &release.Channel{Version: "0.9.18", File: next}}); err != nil {
		t.Fatal(err)
	}
	unlock, err := update.LockSearch(data)
	if err != nil {
		t.Fatal(err)
	}
	cleanupPackages(data, log)
	if !there(old) || !there(next) {
		t.Fatal("während einer Suche aufgeräumt")
	}
	unlock()
	cleanupPackages(data, log)
	if there(old) || !there(next) {
		t.Fatalf("danach: altes Paket %v, neueres %v", there(old), there(next))
	}
}

// Ein bekanntes Update ohne Paketdatei nennt den nächsten Schritt.
func TestPrintStatusMissing(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "0.9.16"
	var b strings.Builder
	printStatus(&b, update.Status{Missing: "0.9.17"}, update.Config{Enabled: true})
	if s := b.String(); !strings.Contains(s, "WinFleet 0.9.17 ist bekannt") || !strings.Contains(s, "neue Suche") || strings.Contains(s, "Verfügbar") {
		t.Fatal(s)
	}
}
