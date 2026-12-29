package releases

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Markierung für Versionen, die am Server signiert wurden (E28). Unter
// Agent-Versionen stehen sie dauerhaft mit Hinweis: Wer den Server
// übernommen hatte, konnte auch den Schlüssel sehen.
const serverSignedFile = "am-server-signiert.json"

// ServerSigned ist ein Eintrag der Markierung.
type ServerSigned struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	By      string    `json:"by"`
}

// ServerSignedList liest die Markierung; ohne Datei leer.
func (r *Repo) ServerSignedList() ([]ServerSigned, error) {
	b, err := os.ReadFile(filepath.Join(r.Dir, serverSignedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []ServerSigned
	return list, json.Unmarshal(b, &list)
}

// MarkServerSigned vermerkt eine Version als am Server signiert.
func (r *Repo) MarkServerSigned(e ServerSigned) error {
	list, err := r.ServerSignedList()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list, func(x ServerSigned) bool { return x.Version == e.Version }) {
		return nil
	}
	list = append(list, e)
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(r.Dir, serverSignedFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(r.Dir, serverSignedFile))
}
