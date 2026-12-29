package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestBackupStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "backup-policy.json")
	s, err := OpenBackup(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Current(); ok || s.Version() != "" {
		t.Fatal("ohne Datei nicht aus")
	}
	if err := s.Off(); err != nil {
		t.Errorf("Ausschalten ohne Datei: %v", err)
	}
	p := protocol.DefaultBackupPolicy()
	p.Rules = []string{"*.iso"}
	p.Version = p.Hash()
	var events []bool
	s.OnChange = func(_ protocol.BackupPolicy, on bool) { events = append(events, on) }
	if err := s.Set(p); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(p); err != nil {
		t.Fatal(err)
	}
	bad := p
	bad.Rules = []string{`D:\..\Windows`}
	bad.Version = bad.Hash()
	if s.Set(bad) == nil || s.Version() != p.Version {
		t.Error("ungültige Policy übernommen")
	}
	// Nach einem Neustart gilt sie weiter, auch ohne Server (E11).
	s2, err := OpenBackup(path, nil)
	if err != nil || s2.Version() != p.Version {
		t.Fatalf("nach Neustart: %q %v", s2.Version(), err)
	}
	if err := s.Off(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("Datei nach dem Ausschalten noch da")
	}
	if len(events) != 2 || !events[0] || events[1] {
		t.Errorf("Ereignisse: %v", events)
	}
	if s3, _ := OpenBackup(path, nil); s3.Version() != "" {
		t.Error("nach dem Ausschalten wieder an")
	}

	// Kaputte, veränderte oder erweiterte Dateien schalten die Sicherung aus.
	for name, content := range map[string]string{
		"kaputt":    `{"policy":`,
		"version":   `{"policy":{"version":"x","windows":[],"catch_up_minutes":10,"system_dirs":false,"rules":[],"markers":[],"repo_volumes":[],"bandwidth_kbps":0,"hyperv":false,"metered":false,"full_read_days":30},"received_at":"2026-12-22T00:00:00Z"}`,
		"unbekannt": `{"policy":{},"received_at":"2026-12-22T00:00:00Z","extra":1}`,
	} {
		os.WriteFile(path, []byte(content), 0o600)
		s, err := OpenBackup(path, nil)
		if err != nil || s.Version() != "" {
			t.Errorf("%s: %q %v", name, s.Version(), err)
		}
	}
}
