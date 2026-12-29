package update

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Phasen eines Tauschs.
const (
	PhaseRunning    = "laeuft"
	PhaseDone       = "fertig"
	PhaseRolledBack = "zurueck"
	PhaseFailed     = "fehler"
)

// ReadyTimeout: So lange wartet der Hilfsprozess auf die Bereitmeldung des
// neuen Servers (E30).
const ReadyTimeout = 2 * time.Minute

// Swap ist der Stand eines Tauschs in data\updates\swap.json. Der
// Hilfsprozess schreibt ihn, der Server übernimmt das Ergebnis beim
// nächsten Start ins Audit-Log.
type Swap struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Actor    string    `json:"actor"`
	Manual   bool      `json:"manual,omitempty"` // manueller Rücksprung
	Phase    string    `json:"phase"`
	Reason   string    `json:"reason,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	Reported bool      `json:"reported,omitempty"`
}

func swapPath(data string) string { return filepath.Join(Dir(data), "swap.json") }

// LoadSwap liest den Stand; ohne Datei nil.
func LoadSwap(data string) (*Swap, error) {
	b, err := os.ReadFile(swapPath(data))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Swap
	return &s, json.Unmarshal(b, &s)
}

// SaveSwap schreibt den Stand sicher (Sync, Umbenennen).
func SaveSwap(data string, s Swap) error {
	if err := os.MkdirAll(Dir(data), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeSync(swapPath(data), b)
}

// PrevDir hält die vorige Version: Programmdatei, Datenbankkopie und Info.
func PrevDir(data string) string { return filepath.Join(Dir(data), "prev") }

// Prev beschreibt die aufgehobene vorige Version.
type Prev struct {
	Version string `json:"version"`
	// DBVersion ist user_version der Datenbankkopie; unterscheidet sie sich
	// von der laufenden Datenbank, gab es eine Migration.
	DBVersion int       `json:"db_version"`
	At        time.Time `json:"at"`
}

// LoadPrev liest die Info der vorigen Version; ohne nil.
func LoadPrev(data string) (*Prev, error) {
	b, err := os.ReadFile(filepath.Join(PrevDir(data), "info.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Prev
	return &p, json.Unmarshal(b, &p)
}

// SavePrev schreibt die Info der vorigen Version.
func SavePrev(data string, p Prev) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeSync(filepath.Join(PrevDir(data), "info.json"), b)
}

func writeSync(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return renameRetry(tmp, path)
}

// renameRetry ersetzt path durch tmp. Unter Windows scheitert das, solange
// ein anderer Prozess path gerade liest (der Dienst schaut alle paar
// Sekunden in swap.json); dann kurz warten und erneut versuchen.
func renameRetry(tmp, path string) error {
	var err error
	for i := 0; i < 50; i++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

// CopyFile kopiert eine Datei mit Sync; dst wird ersetzt.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// Cleanup räumt nach einem erfolgreichen Update auf: entpackte Ordner,
// Prüfordner und ältere Pakete. Die vorige Version (prev) und das Paket der
// laufenden Version bleiben.
func Cleanup(data, keepPackage string) {
	entries, err := os.ReadDir(Dir(data))
	if err != nil {
		return
	}
	for _, e := range entries {
		n := e.Name()
		switch {
		case n == "prev" || n == "helper" || n == keepPackage || n == "status.json" || n == "swap.json" || n == "ready.json":
		case e.IsDir(), filepath.Ext(n) == ".zip", filepath.Ext(n) == ".part":
			os.RemoveAll(filepath.Join(Dir(data), n))
		}
	}
}
