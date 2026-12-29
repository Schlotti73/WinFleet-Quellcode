// Package arp liest die Einträge installierter Programme aus der Registry
// (Uninstall unter HKLM), ergänzt damit das Inventar um Größe und
// Entfernbarkeit (E39, E40), misst auf Klick Installationsordner und entfernt
// Programme, die nicht aus winget stammen.
//
// Der Server nennt nur die Kennung eines Eintrags. Was gemessen oder
// ausgeführt wird, bestimmt allein die Registry des PCs, und die festen
// Sperren gelten auch gegen den Server.
package arp

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Entry ist ein Eintrag unter Uninstall.
type Entry struct {
	ID              string // ARP\Machine\X64\<Schlüssel>
	Key             string
	Name            string
	Version         string
	Publisher       string
	Size            int64 // EstimatedSize in Byte, 0 ohne Angabe
	InstallLocation string
	QuietUninstall  string
	Uninstall       string
	MSI             bool // WindowsInstaller = 1
	NoRemove        bool
	SystemComponent bool
}

// Registry ist der Zugriff auf die Einträge des PCs.
type Registry interface {
	// Get liefert den Eintrag; ok ist falsch, wenn es ihn nicht gibt.
	Get(id string) (e Entry, ok bool, err error)
	// List liefert alle maschinenweiten Einträge beider Sichten.
	List() ([]Entry, error)
}

// Software ergänzt das Inventar und führt inventory.measure und
// software.remove aus.
type Software struct {
	Reg Registry
	// Path ist die Datei der gemessenen Größen (state\sizes.json).
	Path string
	// Own meldet, ob der Eintrag WinFleet selbst gehört.
	Own func(Entry) bool
	// Safe prüft, dass normale Nutzer weder den Eintrag noch Dateien und
	// Ordner in paths ändern können.
	Safe func(e Entry, paths []string) error
	// Folder prüft einen Installationsordner und liefert seinen bereinigten
	// Pfad.
	Folder func(path string) (string, bool)
	// Size misst einen Ordner, bis stop wahr liefert.
	Size func(dir string, stop func() bool) (int64, error)
	// Start führt einen Deinstaller aus.
	Start func(Command) (Process, error)
	// Background führt f mit niedriger Priorität aus.
	Background func(f func())
	Log        *slog.Logger
	Now        func() time.Time

	MeasureLimit time.Duration // Zeitlimit von inventory.measure
	RemoveLimit  time.Duration // Zeitlimit von software.remove
	Settle       time.Duration // so lange darf ein Deinstaller nach dem Eintrag noch aufräumen
	Poll         time.Duration

	mu    sync.Mutex
	sizes map[string]measured // nil: noch nicht geladen
}

// Vorgaben.
const (
	DefaultMeasureLimit = 15 * time.Minute
	DefaultRemoveLimit  = 30 * time.Minute
	DefaultSettle       = 2 * time.Minute
	defaultPoll         = time.Second
)

// measured ist eine gemessene Größe. Sie gilt, bis sich die Version ändert.
type measured struct {
	Version string    `json:"version"`
	Size    int64     `json:"size"`
	At      time.Time `json:"at"`
}

func (s *Software) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

func (s *Software) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Annotate ergänzt einen Inventareintrag. id ist die Kennung des
// installierten Eintrags laut winget, leer wenn unbekannt.
func (s *Software) Annotate(p *protocol.InventoryPackage, id string) {
	unmanaged := p.Source != protocol.SourceWinget
	view, _, ok := protocol.SplitSoftwareEntry(id)
	if !ok || view == "" {
		if unmanaged {
			p.Removal = foreign(id)
		}
		return
	}
	e, found, err := s.Reg.Get(id)
	if err != nil || !found {
		if err != nil {
			s.log().Warn("Eintrag des Programms nicht lesbar", "eintrag", id, "err", err)
		}
		return
	}
	if e.Size > 0 {
		p.Size, p.SizeFrom = min(e.Size, protocol.MaxInventorySize), protocol.SizeInstaller
	} else if m, ok := s.measuredSize(e); ok {
		p.Size, p.SizeFrom, p.MeasuredAt = m.Size, protocol.SizeMeasured, m.At
	}
	if unmanaged {
		if p.ID != id {
			// Das Inventar hat die Kennung gekürzt oder bereinigt.
			p.Removal = protocol.RemovalBadID
			return
		}
		_, p.Removal, _ = s.plan(e)
	}
}

// foreign nennt den Grund für Einträge, die kein maschinenweites Programm
// der Registry sind.
func foreign(id string) string {
	switch {
	case strings.HasPrefix(id, `MSIX\`):
		return protocol.RemovalMSIX
	case strings.HasPrefix(id, `ARP\User\`):
		return protocol.RemovalUser
	case strings.HasPrefix(id, `ARP\Machine\`):
		return protocol.RemovalBadID
	}
	return ""
}

func (s *Software) load() {
	if s.sizes != nil {
		return
	}
	s.sizes = map[string]measured{}
	b, err := os.ReadFile(s.Path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.log().Warn("Gemessene Größen nicht lesbar", "err", err)
		}
		return
	}
	if err := json.Unmarshal(b, &s.sizes); err != nil || s.sizes == nil {
		s.log().Warn("Gemessene Größen unlesbar, werden verworfen", "err", err)
		s.sizes = map[string]measured{}
	}
}

func (s *Software) measuredSize(e Entry) (measured, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	m, ok := s.sizes[e.ID]
	return m, ok && m.Version == e.Version && m.Size >= 0 && m.Size <= protocol.MaxInventorySize && !m.At.IsZero()
}

// saveSizes speichert die Messungen und lässt Einträge weg, die es nicht
// mehr gibt.
func (s *Software) saveSizes(exists map[string]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.sizes {
		if !exists[id] {
			delete(s.sizes, id)
		}
	}
	b, err := json.Marshal(s.sizes)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}
