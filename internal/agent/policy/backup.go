package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

type backupFile struct {
	Policy     protocol.BackupPolicy `json:"policy"`
	ReceivedAt time.Time             `json:"received_at"`
}

// BackupStore hält die lokale Kopie der Sicherungs-Policy
// (state\backup-policy.json, I5). Ohne gültige Datei ist die Sicherung aus:
// Der Agent startet keinen Lauf und meldet sich nicht beim Upload-Weg
// (E21). Sicher für gleichzeitige Nutzung.
type BackupStore struct {
	path string
	log  *slog.Logger
	now  func() time.Time

	// OnChange läuft nach jeder übernommenen Policy und nach dem
	// Abschalten (dann mit on = false).
	OnChange func(p protocol.BackupPolicy, on bool)

	mu sync.Mutex
	f  *backupFile
}

// OpenBackup lädt die gespeicherte Sicherungs-Policy. Fehlt sie oder ist sie
// unbrauchbar, ist die Sicherung aus, bis der Server eine neue nennt.
func OpenBackup(path string, log *slog.Logger) (*BackupStore, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &BackupStore{path: path, log: log, now: time.Now}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	var f backupFile
	if err := protocol.DecodeStrict(bytes.NewReader(b), &f); err != nil {
		log.Error("Gespeicherte Sicherungs-Policy unlesbar, Sicherung aus", "datei", path, "err", err)
		return s, nil
	}
	if err := f.Policy.Validate(); err != nil {
		log.Error("Gespeicherte Sicherungs-Policy ungültig, Sicherung aus", "datei", path, "err", err)
		return s, nil
	}
	s.f = &f
	return s, nil
}

// Current liefert die gültige Sicherungs-Policy; ok ist false, solange die
// Sicherung aus ist.
func (s *BackupStore) Current() (p protocol.BackupPolicy, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return protocol.BackupPolicy{}, false
	}
	return s.f.Policy, true
}

// Version erfüllt client.BackupSync; leer ohne Sicherung.
func (s *BackupStore) Version() string {
	p, _ := s.Current()
	return p.Version
}

// Sync erfüllt client.BackupSync: holen, selbst prüfen, speichern. Meldet
// der Server backup_off, schaltet der Agent die Sicherung ab.
func (s *BackupStore) Sync(ctx context.Context, c *client.Client) error {
	p, err := c.BackupPolicy(ctx)
	if client.IsBackupOff(err) {
		return s.Off()
	}
	if err != nil {
		return err
	}
	return s.Set(p)
}

// Set prüft und übernimmt eine Sicherungs-Policy.
func (s *BackupStore) Set(p protocol.BackupPolicy) error {
	if err := p.Validate(); err != nil {
		return fmt.Errorf("Sicherungs-Policy ungültig: %w", err)
	}
	s.mu.Lock()
	if s.f != nil && p.Version == s.f.Policy.Version {
		s.mu.Unlock()
		return nil
	}
	f := backupFile{Policy: p, ReceivedAt: s.now().UTC()}
	b, err := json.Marshal(f)
	if err == nil {
		err = writeAtomic(s.path, b)
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.f = &f
	s.mu.Unlock()
	s.log.Info("Neue Sicherungs-Policy übernommen", "version", p.Version, "fenster", len(p.Windows),
		"regeln", len(p.Rules), "markierungen", len(p.Markers), "hyperv", p.HyperV)
	if s.OnChange != nil {
		s.OnChange(p, true)
	}
	return nil
}

// Off erfüllt client.BackupSync: Datei löschen, Sicherung aus.
func (s *BackupStore) Off() error {
	s.mu.Lock()
	was := s.f != nil
	err := os.Remove(s.path)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.f = nil
	s.mu.Unlock()
	if was {
		s.log.Info("Sicherung für diesen PC ausgeschaltet, Sicherungs-Policy verworfen")
		if s.OnChange != nil {
			s.OnChange(protocol.BackupPolicy{}, false)
		}
	}
	return nil
}
