package protocol

import (
	"errors"
	"fmt"
	"time"
)

// BackupStepProgress nimmt den Fortschritt eines Laufs an (E35). Er ist nur
// für die Anzeige: Der Agent schickt ihn ohne Wiederholung, der Server hält
// ihn nur im Speicher. Ein Server vor 0.10.1 kennt den Schritt nicht und
// antwortet 404 not_found; der Agent meldet dann in diesem Lauf nichts mehr.
const BackupStepProgress = "progress"

// MinAgentBackupProgress ist die erste Agent-Version, die Fortschritt meldet;
// nur für den Hinweis im Webinterface.
const MinAgentBackupProgress = "0.10.1"

// BackupProgressEvery ist der Abstand der Meldungen.
const BackupProgressEvery = 10 * time.Second

// MaxBackupProgressBytes begrenzt eine Meldung.
const MaxBackupProgressBytes = 4 << 10

// Abschnitte eines Laufs in der Anzeige.
const (
	BackupPhaseCount  = "count"  // zählt vor der ersten Sicherung
	BackupPhaseFiles  = "files"  // geht die Dateien durch
	BackupPhaseCommit = "commit" // lädt das Manifest hoch und schließt ab
)

// BackupProgress ist der Stand eines laufenden Laufs.
type BackupProgress struct {
	Phase string `json:"phase"`
	// Volume ist das Laufwerk, an dem der Lauf gerade ist, etwa "C:".
	Volume string `json:"volume,omitempty"`
	// Total sind die vorher gezählten Dateien, im Abschnitt count die bisher
	// gezählten. Null, wenn der Agent nicht gezählt hat, weil es schon einen
	// Stand gibt: Dann schätzt der Server mit dessen Größe.
	Total BackupCount `json:"total"`
	// Done sind die erledigten Dateien, gelesen oder aus dem letzten Stand
	// übernommen. Große Dateien zählen mit den Bytes schon beim Lesen.
	Done BackupCount `json:"done"`
	// Read sind die Bytes, die der Lauf wirklich gelesen hat.
	Read int64 `json:"read"`
	// DefenderExclusion: Defender prüft gerade nicht, was der Agent liest (E37).
	DefenderExclusion bool `json:"defender_exclusion,omitempty"`
}

// Validate prüft Form und Grenzen. Volume erscheint im Webinterface.
func (p BackupProgress) Validate() error {
	switch p.Phase {
	case BackupPhaseCount, BackupPhaseFiles, BackupPhaseCommit:
	default:
		return fmt.Errorf("phase: %q unbekannt", truncate(p.Phase))
	}
	if !textOK(p.Volume, 100) || !printable(p.Volume) {
		return errors.New("volume: zu lang oder Steuerzeichen")
	}
	if p.Total.validate() != nil || p.Done.validate() != nil || p.Read < 0 {
		return errors.New("negative Zahl")
	}
	return nil
}
