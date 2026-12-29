package restoreallow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestRestoreAllow(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if ok, err := Active(dir, now); ok || err != nil {
		t.Fatalf("ohne Datei: %v %v", ok, err)
	}
	if ok, err := Off(dir, "PC\\admin", now); ok || err != nil {
		t.Fatalf("aufheben ohne Vermerk: %v %v", ok, err)
	}
	until, err := Set(dir, `PC\admin`, map[string]string{"anna": "anna.schmidt"}, now)
	if err != nil || !until.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("setzen: %v %v", until, err)
	}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{now, true}, {now.Add(23 * time.Hour), true}, {now.Add(24 * time.Hour), false}, {now.Add(-time.Minute), false}} {
		if ok, _ := Active(dir, c.at); ok != c.want {
			t.Errorf("%v: %v", c.at, ok)
		}
	}
	if u, ok, err := Users(dir, now); !ok || err != nil || u["anna"] != "anna.schmidt" {
		t.Errorf("Zuordnung: %v %v %v", u, ok, err)
	}
	// Melden: erst scheitert der Server, dann klappt es, dann nichts mehr.
	var sent []protocol.RestoreAllow
	fail := func(context.Context, protocol.RestoreAllow) error { return errors.New("404") }
	send := func(_ context.Context, r protocol.RestoreAllow) error { sent = append(sent, r); return nil }
	if err := Report(ctx, dir, fail); err == nil {
		t.Fatal("Fehler verschluckt")
	}
	if err := Report(ctx, dir, send); err != nil || len(sent) != 1 || sent[0].Until.IsZero() {
		t.Fatalf("melden: %v %+v", err, sent)
	}
	if err := Report(ctx, dir, send); err != nil || len(sent) != 1 {
		t.Fatalf("doppelt gemeldet: %+v", sent)
	}
	if u, ok, _ := Users(dir, now); !ok || u["anna"] == "" {
		t.Error("Zuordnung nach dem Melden verloren")
	}
	if u, ok, _ := Users(dir, now.Add(25*time.Hour)); ok || u != nil {
		t.Error("Zuordnung nach Ablauf")
	}
	if ok, err := Off(dir, `PC\admin`, now.Add(time.Hour)); !ok || err != nil {
		t.Fatalf("aufheben: %v %v", ok, err)
	}
	if ok, _ := Active(dir, now.Add(2*time.Hour)); ok {
		t.Fatal("nach dem Aufheben aktiv")
	}
	if err := Report(ctx, dir, send); err != nil || len(sent) != 2 || !sent[1].Until.IsZero() {
		t.Fatalf("Aufheben melden: %v %+v", err, sent)
	}
	// Eine verlängerte Gültigkeit in der Datei gilt nicht.
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"set_at":"2026-12-22T20:00:00Z","until":"2026-12-30T20:00:00Z","by":"x","reported":true}`), 0o600)
	if ok, _ := Active(dir, now.Add(time.Hour)); ok {
		t.Fatal("mehr als 24 Stunden angenommen")
	}
	os.WriteFile(filepath.Join(dir, FileName), []byte(`kaputt`), 0o600)
	if ok, err := Active(dir, now); ok || err == nil {
		t.Fatalf("kaputte Datei: %v %v", ok, err)
	}
}

func TestParseUsers(t *testing.T) {
	have := []string{"Anna.Schmidt", "bernd"}
	u, err := ParseUsers([]string{"Anna=anna.schmidt", "bernd.ALT=bernd"}, have)
	if err != nil || u["anna"] != "Anna.Schmidt" || u["bernd.alt"] != "bernd" {
		t.Errorf("%v %v", u, err)
	}
	for _, bad := range [][]string{{"anna"}, {"=bernd"}, {"anna="}, {"anna=carla"}, {`anna=..\bernd`}, {`C:\Users\anna=bernd`},
		{"anna=bernd", "Anna=Anna.Schmidt"}, {"anna=bernd", "carla=Bernd"}} {
		if u, err := ParseUsers(bad, have); err == nil {
			t.Errorf("%q angenommen: %v", bad, u)
		}
	}
}
