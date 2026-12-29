package backuprepo

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// CheckKind wählt die Prüfung (S11).
type CheckKind int

// Arten der Prüfung.
const (
	CheckSample    CheckKind = iota // Stichprobe, wöchentlich
	CheckStructure                  // Struktur der Stände, monatlich
	CheckAll                        // alle Packs, nur von Hand
)

// Check prüft das Repository. fraction gilt nur für die Stichprobe, 0 heißt
// repo.DefaultSample.
func Check(ctx context.Context, s *repo.Store, kind CheckKind, fraction float64, now time.Time) (repo.CheckReport, error) {
	maintMu.Lock()
	defer maintMu.Unlock()
	switch kind {
	case CheckStructure:
		return s.CheckStructure(ctx, now)
	case CheckAll:
		return s.CheckAll(ctx, now)
	}
	if fraction <= 0 {
		fraction = repo.DefaultSample
	}
	return s.CheckSample(ctx, now, fraction)
}

// CheckSummary fasst eine Prüfung für das Audit-Log zusammen.
func CheckSummary(r repo.CheckReport) string {
	var parts []string
	if r.Packs > 0 {
		parts = append(parts, fmt.Sprintf("%d Packs gelesen (%s, %d Chunks)", r.Packs, GB(r.Bytes), r.Blobs))
	}
	if r.Snapshots > 0 {
		parts = append(parts, fmt.Sprintf("%d Stände geprüft", r.Snapshots))
	}
	if r.BadBlobs > 0 {
		parts = append(parts, fmt.Sprintf("%d Chunks beschädigt und aus dem Index genommen", r.BadBlobs))
	}
	if n := len(r.BadPacks); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Packs mit beschädigten Datensätzen", n))
	}
	if n := len(r.MissingPacks); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Pack-Dateien fehlen", n))
	}
	if n := len(r.Reconciled); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Pack-Dateien nachgetragen", n))
	}
	if n := len(r.BadFiles); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Stände mit unlesbarer Datei oder Manifest", n))
	}
	if n := len(r.Damaged); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Stände beschädigt", n))
	} else {
		parts = append(parts, "keine beschädigten Stände")
	}
	return strings.Join(parts, "; ")
}
