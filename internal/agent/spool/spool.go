// Package spool puffert Ergebnisse, bis der Server sie angenommen hat.
//
// Jedes Ergebnis liegt als eigene Datei, benannt nach der Befehls-ID. Ein
// zweites Ergebnis mit derselben ID überschreibt das erste nicht, und der
// Server speichert ohnehin nur das erste. Nachliefern darf also doppelt
// laufen. Der Spool ist begrenzt, damit er bei langem Serverausfall nicht
// unbegrenzt wächst; dann fällt das Älteste weg.
package spool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Grenzen des Spools.
const (
	DefaultMaxFiles = 1000
	DefaultMaxBytes = 50 << 20
)

// Spool ist ein Ordner mit Ergebnissen.
type Spool struct {
	dir      string
	maxFiles int
	maxBytes int64
	log      *slog.Logger

	mu   sync.Mutex
	wake chan struct{}
}

// Open öffnet den Spool in dir.
func Open(dir string, maxFiles int, maxBytes int64, log *slog.Logger) (*Spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Spool{dir: dir, maxFiles: maxFiles, maxBytes: maxBytes, log: log, wake: make(chan struct{}, 1)}, nil
}

func (s *Spool) path(id string) string { return filepath.Join(s.dir, id+".json") }

// Put legt ein Ergebnis ab. Liegt für die ID schon eines, bleibt es.
func (s *Spool) Put(r protocol.Result) error {
	if err := r.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if int64(len(b)) > s.maxBytes {
		return fmt.Errorf("Ergebnis %s größer als der Spool", r.CommandID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.path(r.CommandID)); err == nil {
		return nil
	}
	if err := s.makeRoom(int64(len(b))); err != nil {
		return err
	}
	if err := writeAtomic(s.path(r.CommandID), b); err != nil {
		return err
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

type file struct {
	id   string
	size int64
	mod  time.Time
}

func (s *Spool) files() ([]file, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []file
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !protocol.ValidCommandID(id) {
			continue // temporäre oder fremde Dateien
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, file{id, info.Size(), info.ModTime()})
	}
	slices.SortFunc(out, func(a, b file) int { return a.mod.Compare(b.mod) })
	return out, nil
}

// makeRoom löscht die ältesten Ergebnisse, bis ein neues der Größe n passt.
func (s *Spool) makeRoom(n int64) error {
	fs, err := s.files()
	if err != nil {
		return err
	}
	var total int64
	for _, f := range fs {
		total += f.size
	}
	for len(fs) > 0 && (len(fs)+1 > s.maxFiles || total+n > s.maxBytes) {
		old := fs[0]
		fs = fs[1:]
		total -= old.size
		if err := os.Remove(s.path(old.id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.log.Warn("Spool voll, ältestes Ergebnis verworfen", "command", old.id)
	}
	return nil
}

// List liefert alle Ergebnisse, älteste zuerst.
func (s *Spool) List() ([]protocol.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, err := s.files()
	if err != nil {
		return nil, err
	}
	var out []protocol.Result
	for _, f := range fs {
		b, err := os.ReadFile(s.path(f.id))
		if err != nil {
			continue
		}
		var r protocol.Result
		if err := json.Unmarshal(b, &r); err != nil || r.CommandID != f.id {
			s.log.Warn("unlesbares Ergebnis im Spool verworfen", "datei", f.id)
			os.Remove(s.path(f.id))
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// Remove löscht ein geliefertes Ergebnis.
func (s *Spool) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SendFunc liefert ein Ergebnis an den Server.
type SendFunc func(ctx context.Context, r protocol.Result) error

// Permanent entscheidet, ob ein Fehler beim Senden endgültig ist (der Server
// lehnt das Ergebnis ab und wird es nie annehmen).
type Permanent func(error) bool

// Run liefert Ergebnisse, sobald welche da sind, und sonst alle interval
// erneut. Endet mit ctx.
func (s *Spool) Run(ctx context.Context, send SendFunc, permanent Permanent, interval time.Duration) {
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

// Flush versucht, alle Ergebnisse zu liefern. Beim ersten vorübergehenden
// Fehler hört es auf; der nächste Versuch kommt später.
func (s *Spool) Flush(ctx context.Context, send SendFunc, permanent Permanent) {
	list, err := s.List()
	if err != nil {
		s.log.Error("Spool lesen", "err", err)
		return
	}
	for _, r := range list {
		if ctx.Err() != nil {
			return
		}
		err := send(ctx, r)
		switch {
		case err == nil:
			s.Remove(r.CommandID)
		case permanent != nil && permanent(err):
			s.log.Warn("Server lehnt Ergebnis ab, verworfen", "command", r.CommandID, "err", err)
			s.Remove(r.CommandID)
		default:
			s.log.Info("Ergebnis noch nicht geliefert", "command", r.CommandID, "err", err)
			return
		}
	}
}

func writeAtomic(path string, data []byte) error {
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
