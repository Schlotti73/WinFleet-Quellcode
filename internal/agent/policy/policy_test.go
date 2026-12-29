package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "policy.json")
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version() != protocol.DefaultPolicy().Version || len(s.Current().Windows) != 0 {
		t.Fatal("ohne Datei nicht der Standard")
	}
	p := protocol.DefaultPolicy()
	p.Windows = []protocol.Window{{Days: []int{2}, Start: "19:00", Minutes: 240}}
	p.Version = p.Hash()
	changed := 0
	s.OnChange = func(protocol.Policy) { changed++ }
	if err := s.Set(p); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(p); err != nil || changed != 1 {
		t.Errorf("gleiche Version zweimal übernommen: %d", changed)
	}
	bad := p
	bad.Reboot = "sofort"
	bad.Version = bad.Hash()
	if err := s.Set(bad); err == nil || s.Current().Reboot != protocol.DefaultRebootRule {
		t.Error("ungültige Policy übernommen")
	}
	// Nach dem Neustart des Agents gilt die gespeicherte Policy.
	s2, err := Open(path, nil)
	if err != nil || s2.Version() != p.Version {
		t.Fatalf("nicht gespeichert: %v", err)
	}
	// Eine veränderte Datei fällt auf den Standard zurück.
	os.WriteFile(path, []byte(`{"policy":{"version":"x"}}`), 0o600)
	s3, _ := Open(path, nil)
	if s3.Version() != protocol.DefaultPolicy().Version {
		t.Error("veränderte Datei übernommen")
	}
}
