package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestBackupMarkers(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now()
	vol := "11111111-2222-3333-4444-555555555555"
	sha := strings.Repeat("a", 64)
	rep := []protocol.BackupMarker{
		{Volume: vol, Path: `\Spiele`, SHA256: sha, Content: "Spiele", State: protocol.MarkerPending, BackupCount: protocol.BackupCount{Files: 3, Bytes: 900}},
		{Volume: vol, Path: `\Kaputt`, State: protocol.MarkerInvalid},
		{Volume: vol, Path: `..\x`, SHA256: sha, State: protocol.MarkerPending}, // ungültig, verworfen
	}
	if err := s.NoteBackupMarkers(ctx, "pc1", rep, false, now); err != nil {
		t.Fatal(err)
	}
	list, err := s.BackupMarkers(ctx, "pc1")
	if err != nil || len(list) != 1 || list[0].State != MarkerPending || list[0].Files != 3 || list[0].Content != "Spiele" {
		t.Fatalf("%+v %v", list, err)
	}
	if c, _ := s.ConfirmedBackupMarkers(ctx); len(c) != 0 {
		t.Fatalf("wartende als bestätigt: %v", c)
	}
	m := protocol.Marker{Volume: vol, Path: `\SPIELE`, SHA256: sha} // Groß- und Kleinschreibung egal
	if err := s.ConfirmBackupMarker(ctx, Actor{User: "cli"}, "pc1", m, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmBackupMarker(ctx, Actor{User: "cli"}, "pc2", m, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fremder PC: %v", err)
	}
	// Ein neuer Bericht ändert die Bestätigung nicht.
	if err := s.NoteBackupMarkers(ctx, "pc1", rep[:1], false, now); err != nil {
		t.Fatal(err)
	}
	c, err := s.ConfirmedBackupMarkers(ctx)
	if err != nil || len(c["pc1"]) != 1 || c["pc1"][0].Path != `\Spiele` {
		t.Fatalf("%v %v", c, err)
	}

	// Markierungen und Volumes des Servers.
	own := []ServerBackupMarker{{Marker: protocol.Marker{Volume: vol, Path: `\ProgramData\WinFleet`, SHA256: sha}, Content: "Datenordner"}}
	gk := strings.Repeat("ab", 32)
	if changed, err := s.SetServerBackup(ctx, own, []string{vol}, "", now); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if changed, err := s.SetServerBackup(ctx, own, []string{vol}, "", now); err != nil || changed {
		t.Fatalf("unverändert geschrieben: %v %v", changed, err)
	}
	if k, err := s.ServerGuardianKey(ctx); err != nil || k != "" {
		t.Fatalf("Schlüssel %q %v", k, err)
	}
	if changed, err := s.SetServerBackup(ctx, own, []string{vol}, gk, now); err != nil || !changed {
		t.Fatalf("Schlüssel nicht eingetragen: %v %v", changed, err)
	}
	if k, _ := s.ServerGuardianKey(ctx); k != gk {
		t.Fatalf("Schlüssel %q", k)
	}
	c, _ = s.ConfirmedBackupMarkers(ctx)
	if v, _ := s.ServerBackupVolumes(ctx); len(c[""]) != 1 || len(v) != 1 {
		t.Fatalf("%v %v", c, v)
	}
	if err := s.RemoveBackupMarker(ctx, Actor{User: "cli"}, "", own[0].Marker, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Markierung des Servers entfernt: %v", err)
	}
	if err := s.RemoveBackupMarker(ctx, Actor{User: "cli"}, "pc1", m, now); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.SetServerBackup(ctx, nil, nil, "", now); err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if k, _ := s.ServerGuardianKey(ctx); k != "" {
		t.Fatalf("Schlüssel bleibt: %q", k)
	}
	if c, _ := s.ConfirmedBackupMarkers(ctx); len(c) != 0 {
		t.Fatalf("%v", c)
	}
}

// TestBackupMarkerDecisions: ablehnen, zurücknehmen, Obergrenze und das
// Verschwinden wartender Markierungen nach einem abgeschlossenen Lauf (I13).
func TestBackupMarkerDecisions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now()
	vol := "11111111-2222-3333-4444-555555555555"
	sha := func(i int) string { return fmt.Sprintf("%064x", i) }
	mk := func(i int) protocol.BackupMarker {
		return protocol.BackupMarker{Volume: vol, Label: "C:", Path: fmt.Sprintf(`\Ordner%d`, i), SHA256: sha(i), Content: "Grund\nzwei", State: protocol.MarkerPending}
	}
	id := func(i int) protocol.Marker {
		return protocol.Marker{Volume: vol, Path: fmt.Sprintf(`\ordner%d`, i), SHA256: sha(i)}
	}
	state := func() map[string]string {
		t.Helper()
		list, err := s.BackupMarkers(ctx, "pc1")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, x := range list {
			if x.Label != "C:" {
				t.Errorf("Label %q", x.Label)
			}
			m[x.Marker.Path] = x.State
		}
		return m
	}
	a := Actor{User: "d.admin"}
	note := func(complete bool, list ...protocol.BackupMarker) {
		t.Helper()
		if err := s.NoteBackupMarkers(ctx, "pc1", list, complete, now); err != nil {
			t.Fatal(err)
		}
	}
	note(true, mk(1), mk(2), mk(3))
	if err := s.RejectBackupMarker(ctx, a, "pc1", id(1), now); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmBackupMarker(ctx, a, "pc1", id(2), now); err != nil {
		t.Fatal(err)
	}
	// Abgelehnt meldet sich nicht erneut; ein abgebrochener Lauf ohne
	// Markierungen lässt die wartende stehen, ein abgeschlossener nicht.
	note(false, mk(1))
	if got := state(); got[`\Ordner1`] != MarkerRejected || got[`\Ordner2`] != MarkerConfirmed || got[`\Ordner3`] != MarkerPending {
		t.Fatalf("%v", got)
	}
	note(true)
	if got := state(); len(got) != 2 || got[`\Ordner1`] != MarkerRejected || got[`\Ordner2`] != MarkerConfirmed {
		t.Fatalf("nach dem Lauf: %v", got)
	}
	// Zurücknehmen.
	if err := s.RejectBackupMarker(ctx, a, "pc1", id(2), now); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.ConfirmedBackupMarkers(ctx); len(c) != 0 {
		t.Fatalf("zurückgenommen, aber in der Policy: %v", c)
	}
	entries, err := s.AuditFor(ctx, []string{"backup.marker.reject"}, 10)
	if err != nil || len(entries) != 2 || !strings.Contains(entries[0].Detail, "vorher confirmed") || !strings.Contains(entries[0].Detail, `Grund\nzwei`) ||
		!strings.Contains(entries[0].Target, `\Ordner2 `+sha(2)) {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
	// Mehr nimmt die Policy nicht auf.
	var many []protocol.BackupMarker
	for i := 10; i < 10+protocol.MaxBackupMarkers+1; i++ {
		many = append(many, mk(i))
	}
	note(true, many...)
	for i := 10; i < 10+protocol.MaxBackupMarkers; i++ {
		if err := s.ConfirmBackupMarker(ctx, a, "pc1", id(i), now); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := s.ConfirmBackupMarker(ctx, a, "pc1", id(10+protocol.MaxBackupMarkers), now); !errors.Is(err, ErrTooManyMarkers) {
		t.Fatalf("über der Grenze: %v", err)
	}
}
