// Package layout beschreibt die Ablage des Agents. Der Wurzelordner bleibt
// kurz, weil das Winget-Modul tief verschachtelt ist und die Signaturprüfung
// in langen Pfaden Dateien nicht mehr findet (Spike, Pfadlänge).
package layout

import (
	"os"
	"path/filepath"
)

// Layout ist die Ablage unter einem Wurzelordner.
type Layout struct{ Root string }

// Default ist %ProgramData%\wus.
func Default() Layout {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return Layout{Root: filepath.Join(pd, "wus")}
}

// Identity enthält Zertifikat, geschützten Schlüssel und gepinnte CA.
func (l Layout) Identity() string { return filepath.Join(l.Root, "id") }

// Runtime ist der Ordner eines Laufzeitpakets (PowerShell 7 und Modul).
func (l Layout) Runtime(version string) string { return filepath.Join(l.Root, "rt", version) }

// RuntimeBase enthält alle Laufzeitpakete.
func (l Layout) RuntimeBase() string { return filepath.Join(l.Root, "rt") }

// Scripts ist der Ordner der entpackten Skripte eines Agent-Stands.
func (l Layout) Scripts(hash string) string { return filepath.Join(l.Root, "ps", hash) }

// ScriptsBase enthält alle entpackten Skriptstände.
func (l Layout) ScriptsBase() string { return filepath.Join(l.Root, "ps") }

// State enthält Warteschlange und bekannte Befehls-IDs.
func (l Layout) State() string { return filepath.Join(l.Root, "state") }

// Spool enthält noch nicht gelieferte Ergebnisse.
func (l Layout) Spool() string { return filepath.Join(l.Root, "spool") }

// Log ist die Logdatei.
func (l Layout) Log() string { return filepath.Join(l.Root, "log", "agent.log") }

// Update enthält während eines Agent-Updates die neue Datei (new\) und die
// Sicherung der alten (prev\), die zugleich als Wächter läuft.
func (l Layout) Update() string { return filepath.Join(l.Root, "upd") }

// RuntimeZips enthält per Update geladene Laufzeitpakete, damit der Agent
// sie bei Bedarf erneut entpacken kann.
func (l Layout) RuntimeZips() string { return filepath.Join(l.Root, "rtzip") }

// Temp ist der Temp-Ordner der Skripte.
func (l Layout) Temp() string { return filepath.Join(l.Root, "tmp") }
