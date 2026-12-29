// Package selfupdate tauscht den Agent gegen ein signiertes neues Release
// (E7). Ablauf:
//
//  1. Der laufende Agent (Auftrag agent.update) prüft das Manifest: Signatur
//     zuerst, dann Version, Mindestversion, Datei, Laufzeitpaket und den
//     Selbsttest der neuen Datei. Er sichert seine eigene Datei nach
//     upd\prev, schreibt den Stand „staged“ und startet den Wächter als
//     geplante Aufgabe. Der Auftrag verlässt die Warteschlange ohne
//     Ergebnis; das Ergebnis entsteht später aus dem Stand.
//  2. Der Wächter ist die gesicherte alte Datei. Er beendet den Dienst,
//     tauscht die Datei atomar (MoveFileEx), schreibt „trial“ und startet
//     den Dienst. Erreicht die neue Version den Server nicht innerhalb von 5
//     Minuten, stellt er die alte Datei wieder her („rolled_back“). Die
//     Aufgabe startet auch beim Systemstart, damit ein Stromausfall während
//     der Probezeit nicht bei einer ungeprüften Version endet.
//  3. Der neue Agent bestätigt nach dem ersten angenommenen Heartbeat
//     (Markierung update-ok.json). Nach dem Ende des Wächters räumt er auf
//     und legt das Ergebnis in den Spool.
//
// Ein Rücksprung stellt Agent und Laufzeitpaket gemeinsam zurück: Das alte
// Laufzeitpaket bleibt liegen, bis die neue Version bestätigt ist, und die
// alte Agent-Datei nutzt nur ihr eigenes.
package selfupdate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Phasen des Stands.
const (
	PhaseStaged     = "staged"      // geprüft, alte Datei gesichert, Tausch steht aus
	PhaseTrial      = "trial"       // neue Datei an ihrem Platz, Probezeit läuft
	PhaseDone       = "done"        // bestätigt, Wächter beendet
	PhaseRolledBack = "rolled_back" // alte Datei wiederhergestellt
)

// State ist der Stand eines Updates in state\update.json. Nach dem
// Schreiben von „staged“ ändert ihn nur noch der Wächter; der neue Agent
// bestätigt über eine eigene Datei, damit keine Änderung verloren geht.
type State struct {
	CommandID   string    `json:"command_id"`
	Phase       string    `json:"phase"`
	From        string    `json:"from"`
	To          string    `json:"to"`
	RuntimeFrom string    `json:"runtime_from"`
	RuntimeTo   string    `json:"runtime_to"`
	Exe         string    `json:"exe"` // Datei des Dienstes
	NewSHA256   string    `json:"new_sha256"`
	PrevSHA256  string    `json:"prev_sha256"`
	StartedAt   time.Time `json:"started_at"`
	SwappedAt   time.Time `json:"swapped_at,omitzero"`
	Deadline    time.Time `json:"deadline,omitzero"`
	// ErrorCode und Detail beschreiben einen Rücksprung; ohne Code gilt
	// rolled_back.
	ErrorCode string `json:"error,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Confirmation schreibt der neue Agent, sobald er den Server erreicht hat.
type Confirmation struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

// FailedVersion ist eine Version, die hier schon gescheitert ist und nicht
// erneut versucht wird.
type FailedVersion struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Detail  string    `json:"detail,omitempty"`
}

// Files sind die Dateien eines Updates.
type Files struct {
	State     string // state\update.json
	Confirm   string // state\update-ok.json
	Failed    string // state\update-failed.json
	KeyState  string // state\release-key.json, geltender Schlüssel nach einem Wechsel (E27)
	NewExe    string // upd\new\winfleet-agent.exe
	PrevExe   string // upd\prev\winfleet-agent.exe
	UpdateDir string // upd
	ZipDir    string // rtzip
}

// NewFiles leitet die Pfade aus Zustands-, Update- und Paketordner ab.
func NewFiles(stateDir, updateDir, zipDir string) Files {
	return Files{
		State:     filepath.Join(stateDir, "update.json"),
		Confirm:   filepath.Join(stateDir, "update-ok.json"),
		Failed:    filepath.Join(stateDir, "update-failed.json"),
		KeyState:  filepath.Join(stateDir, "release-key.json"),
		NewExe:    filepath.Join(updateDir, "new", "winfleet-agent.exe"),
		PrevExe:   filepath.Join(updateDir, "prev", "winfleet-agent.exe"),
		UpdateDir: updateDir,
		ZipDir:    zipDir,
	}
}

// LoadState liest den Stand; nil heißt: kein Update offen.
func LoadState(path string) (*State, error) {
	var st State
	ok, err := readJSON(path, &st)
	if err != nil || !ok {
		return nil, err
	}
	return &st, nil
}

// SaveState schreibt den Stand atomar.
func SaveState(path string, st State) error { return writeJSON(path, st) }

// LoadConfirmation liest die Bestätigung; nil heißt: keine.
func LoadConfirmation(path string) (*Confirmation, error) {
	var c Confirmation
	ok, err := readJSON(path, &c)
	if err != nil || !ok {
		return nil, err
	}
	return &c, nil
}

// LoadFailed liest die gescheiterten Versionen.
func LoadFailed(path string) ([]FailedVersion, error) {
	var list []FailedVersion
	_, err := readJSON(path, &list)
	return list, err
}

// AddFailed merkt eine gescheiterte Version (höchstens 50, neueste zuletzt).
func AddFailed(path string, f FailedVersion) error {
	list, err := LoadFailed(path)
	if err != nil {
		return err
	}
	for _, e := range list {
		if e.Version == f.Version {
			return nil
		}
	}
	list = append(list, f)
	if len(list) > 50 {
		list = list[len(list)-50:]
	}
	return writeJSON(path, list)
}

func readJSON(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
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
