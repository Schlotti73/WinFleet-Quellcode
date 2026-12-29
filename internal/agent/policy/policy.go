// Package policy hält die lokale Kopie der Policy (state\policy.json):
// Wartungsfenster, Verschieben, Neustart-Regel und Ausnahmen. Der Agent
// arbeitet damit auch, wenn der Server nicht erreichbar ist (E11).
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

type file struct {
	Policy     protocol.Policy `json:"policy"`
	ReceivedAt time.Time       `json:"received_at"`
}

// Store ist sicher für gleichzeitige Nutzung.
type Store struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	// OnChange läuft nach jeder übernommenen neuen Policy.
	OnChange func(protocol.Policy)

	mu sync.Mutex
	f  file
}

// Open lädt die gespeicherte Policy. Fehlt sie oder ist sie unbrauchbar,
// gilt der Standard (kein Wartungsfenster); das ist sicher, weil dann nur
// „Jetzt ausführen“ einen Lauf startet.
func Open(path string, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Store{path: path, log: log, now: time.Now, f: file{Policy: protocol.DefaultPolicy()}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		log.Error("Gespeicherte Policy unlesbar, es gilt der Standard", "datei", path, "err", err)
		return s, nil
	}
	if err := f.Policy.Validate(); err != nil {
		log.Error("Gespeicherte Policy ungültig, es gilt der Standard", "datei", path, "err", err)
		return s, nil
	}
	s.f = f
	return s, nil
}

// Current liefert die gültige Policy.
func (s *Store) Current() protocol.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Policy
}

// Version erfüllt client.PolicySync.
func (s *Store) Version() string { return s.Current().Version }

// Sync erfüllt client.PolicySync: holen, selbst prüfen, speichern.
func (s *Store) Sync(ctx context.Context, c *client.Client) error {
	p, err := c.Policy(ctx)
	if err != nil {
		return err
	}
	return s.Set(p)
}

// Set prüft und übernimmt eine Policy.
func (s *Store) Set(p protocol.Policy) error {
	if err := p.Validate(); err != nil {
		return fmt.Errorf("Policy ungültig: %w", err)
	}
	s.mu.Lock()
	if p.Version == s.f.Policy.Version {
		s.mu.Unlock()
		return nil
	}
	f := file{Policy: p, ReceivedAt: s.now().UTC()}
	b, err := json.Marshal(f)
	if err == nil {
		err = writeAtomic(s.path, b)
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.f = f
	s.mu.Unlock()
	s.log.Info("Neue Policy übernommen", "version", p.Version, "fenster", len(p.Windows), "ausnahmen", len(p.Exclusions), "neustart", p.Reboot)
	if s.OnChange != nil {
		s.OnChange(p)
	}
	return nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
