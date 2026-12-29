package protocol

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

// PathProgress nimmt Fortschrittsmeldungen eines laufenden Auftrags an
// (mTLS). Sie sind nur für die Live-Anzeige gedacht: Der Agent schickt sie
// ohne Wiederholung, der Server hält sie nur im Speicher. Das verbindliche
// Ergebnis kommt wie bisher über PathResult.
const PathProgress = "/v1/progress"

// Arten von Fortschrittsmeldungen.
const (
	ProgressPartStart = "part_start" // ein Teil von run.now beginnt (Part)
	ProgressPartDone  = "part_done"  // ein Teil ist fertig (Part, Outcome=done|failed, Detail)
	ProgressInventory = "inventory"  // Inventar erhoben (Detail)
	ProgressPkgStart  = "pkg_start"  // Upgrade eines Pakets beginnt (Package, Name, From, To)
	ProgressPkgRetry  = "pkg_retry"  // Versuch gescheitert, Pause (Attempt, Error, WaitSeconds)
	ProgressPkgDone   = "pkg_done"   // Paket fertig (Outcome, Error, From, To, Attempt)
	ProgressPkgStep   = "pkg_step"   // Uninstall-Install: neuer Schritt (Outcome=Schritt, Detail, ab M7)
	// Paket steht an (Package, Name, From, To, Index, Total): vor dem
	// ersten Upgrade einmal je Paket, damit die Live-Ansicht auch zeigt, was
	// noch offen ist. Ab Agent 0.9.4; Server vor 0.9.12 lehnen die Art ab.
	ProgressPkgQueued = "pkg_queued"
)

var progressKinds = map[string]bool{ProgressPartStart: true, ProgressPartDone: true, ProgressInventory: true,
	ProgressPkgStart: true, ProgressPkgRetry: true, ProgressPkgDone: true, ProgressPkgStep: true, ProgressPkgQueued: true}

// Grenzen für Fortschrittsmeldungen.
const (
	MaxProgressBytes = 8 << 10
	maxProgressField = 300
	MaxProgressTotal = 10_000
)

// Progress ist eine Fortschrittsmeldung.
type Progress struct {
	CommandID   string    `json:"command_id"`
	Seq         int       `json:"seq"` // fortlaufend je Auftrag, ab 1
	At          time.Time `json:"at"`
	Kind        string    `json:"kind"`
	Part        string    `json:"part,omitempty"`
	Package     string    `json:"package,omitempty"`
	Name        string    `json:"name,omitempty"`
	From        string    `json:"from,omitempty"`
	To          string    `json:"to,omitempty"`
	Attempt     int       `json:"attempt,omitempty"`
	MaxAttempts int       `json:"max_attempts,omitempty"`
	WaitSeconds int       `json:"wait_seconds,omitempty"`
	Outcome     string    `json:"outcome,omitempty"`
	Error       string    `json:"error,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	// Index und Total: Paket Index von Total in diesem Teil, bei pkg_start
	// und pkg_done einer Liste (Upgrade aller Pakete, Windows Update). Ab
	// Agent 0.9.2; ältere Agents lassen sie weg, Server vor 0.9.11 lehnen
	// sie als unbekannte Felder ab.
	Index int `json:"index,omitempty"`
	Total int `json:"total,omitempty"`
}

// Validate prüft Form und Grenzen.
func (p Progress) Validate() error {
	if !ValidCommandID(p.CommandID) {
		return errors.New("command_id ungültig")
	}
	if !progressKinds[p.Kind] {
		return fmt.Errorf("kind %q unbekannt", p.Kind)
	}
	if p.Seq < 1 || p.Seq > 1_000_000 || p.Attempt < 0 || p.Attempt > 100 || p.MaxAttempts < 0 || p.MaxAttempts > 100 ||
		p.WaitSeconds < 0 || p.WaitSeconds > 24*3600 {
		return errors.New("Zahlen außerhalb der Grenzen")
	}
	if p.Total < 0 || p.Total > MaxProgressTotal || p.Index < 0 || p.Index > p.Total {
		return errors.New("index oder total außerhalb der Grenzen")
	}
	if p.At.IsZero() {
		return errors.New("at fehlt")
	}
	if p.Package != "" && !ValidPackageID(p.Package) {
		return errors.New("package ungültig")
	}
	for name, v := range map[string]string{"part": p.Part, "name": p.Name, "from": p.From, "to": p.To,
		"outcome": p.Outcome, "error": p.Error, "detail": p.Detail} {
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > maxProgressField || !printable(v) {
			return fmt.Errorf("%s: zu lang, kein UTF-8 oder Steuerzeichen", name)
		}
	}
	return nil
}
