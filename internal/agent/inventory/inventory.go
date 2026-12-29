// Package inventory hält den letzten Inventarstand des Agents und liefert
// ihn an den Server.
//
// Anders als Auftragsergebnisse zählt beim Inventar nur der neueste Stand.
// Er liegt als eine Datei im Zustandsordner, zusammen mit der Angabe, ob der
// Server ihn schon hat. Ein neuer Stand ersetzt einen noch nicht gelieferten.
// So überlebt das Inventar einen Neustart, und nach einem Serverausfall geht
// genau ein aktueller Stand hinaus.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// MaxAge ist das größte Alter des Inventars, bevor der Agent von sich aus ein
// neues erhebt (E17: mindestens täglich).
const MaxAge = 24 * time.Hour

// SendFunc liefert ein Inventar an den Server.
type SendFunc func(ctx context.Context, inv protocol.Inventory) error

// Permanent entscheidet, ob ein Fehler endgültig ist.
type Permanent func(error) bool

type file struct {
	Inventory protocol.Inventory `json:"inventory"`
	Sent      bool               `json:"sent"`
}

// Store ist der gespeicherte Stand.
type Store struct {
	path string
	log  *slog.Logger

	mu   sync.Mutex
	cur  *file
	wake chan struct{}
}

// Open lädt den Stand aus path. Eine unlesbare Datei gilt als fehlend: Das
// Inventar lässt sich jederzeit neu erheben, anders als ein Auftragszustand.
func Open(path string, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Store{path: path, log: log, wake: make(chan struct{}, 1)}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f file
		if err := json.Unmarshal(b, &f); err != nil || f.Inventory.Validate() != nil {
			log.Warn("gespeichertes Inventar unlesbar, wird neu erhoben", "datei", path)
		} else {
			s.cur = &f
		}
	}
	return s, nil
}

// Update speichert einen neuen Stand und weckt das Senden. Ein Stand, der
// älter ist als der gespeicherte, wird ignoriert.
func (s *Store) Update(inv protocol.Inventory) error {
	if err := inv.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && inv.CollectedAt.Before(s.cur.Inventory.CollectedAt) {
		return nil
	}
	f := &file{Inventory: inv}
	if err := s.save(f); err != nil {
		return err
	}
	s.cur = f
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (s *Store) save(f *file) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeAtomic(s.path, b)
}

// CollectedAt liefert den Zeitpunkt des gespeicherten Stands, sonst die
// Nullzeit.
func (s *Store) CollectedAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return time.Time{}
	}
	return s.cur.Inventory.CollectedAt
}

// Current liefert den gespeicherten Stand, ohne einen leer. Der Aufrufer
// ändert die Liste nicht.
func (s *Store) Current() protocol.Inventory {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return protocol.Inventory{}
	}
	return s.cur.Inventory
}

// Due meldet, ob ein neues Inventar fällig ist.
func (s *Store) Due(now time.Time) bool {
	at := s.CollectedAt()
	return at.IsZero() || now.Sub(at) >= MaxAge || at.After(now.Add(time.Hour))
}

// Flush liefert den Stand, falls er noch nicht beim Server ist.
func (s *Store) Flush(ctx context.Context, send SendFunc, permanent Permanent) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil || cur.Sent {
		return
	}
	err := send(ctx, cur.Inventory)
	if err != nil && permanent != nil && permanent(err) {
		// Ein Server vor 0.10.2, etwa nach einem Rücksprung, kennt Größe und
		// Entfernbarkeit nicht: ohne sie noch einmal, statt gar nicht.
		if basic, changed := cur.Inventory.Basic(); changed {
			s.log.Info("Server lehnt das Inventar ab, neuer Versuch ohne Größe und Entfernbarkeit", "err", err)
			err = send(ctx, basic)
		}
	}
	switch {
	case err == nil:
	case permanent != nil && permanent(err):
		s.log.Warn("Server lehnt Inventar ab, verworfen", "err", err)
	default:
		s.log.Info("Inventar noch nicht geliefert", "err", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != cur {
		return // inzwischen neuer Stand, der geht beim nächsten Mal
	}
	done := &file{Inventory: cur.Inventory, Sent: true}
	if err := s.save(done); err != nil {
		s.log.Error("Inventarstand speichern", "err", err)
		return
	}
	s.cur = done
	if err == nil {
		s.log.Info("Inventar geliefert", "pakete", len(cur.Inventory.Packages), "stand", cur.Inventory.CollectedAt)
	}
}

// Run liefert neue Stände sofort und versucht es sonst alle interval erneut.
func (s *Store) Run(ctx context.Context, send SendFunc, permanent Permanent, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.Flush(ctx, send, permanent)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
