// Package restoreallow hält den lokalen Vermerk für den Modus original von
// backup.restore (S8, S17): gesetzt nur am PC mit winfleet-agent
// restore-allow, nie vom Server, gültig protocol.RestoreAllowFor lang. Der
// Dienst meldet jedes Setzen und Aufheben einmal fürs Audit-Log.
package restoreallow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// FileName liegt im Ordner state.
const FileName = "restore-allow.json"

type record struct {
	protocol.RestoreAllow
	// Users ordnet alte Profilordner (klein) neuen zu. Das bleibt hier und
	// geht nicht an den Server.
	Users    map[string]string `json:"users,omitempty"`
	Reported bool              `json:"reported"`
}

func path(state string) string { return filepath.Join(state, FileName) }

func load(state string) (record, error) {
	var r record
	b, err := os.ReadFile(path(state))
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

func save(state string, r record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path(state), b)
}

// Set setzt den Vermerk ab now für 24 Stunden; ein bestehender wird mit
// seiner Zuordnung der Profile ersetzt.
func Set(state, by string, users map[string]string, now time.Time) (time.Time, error) {
	r := record{RestoreAllow: protocol.RestoreAllow{SetAt: now.UTC(), Until: now.UTC().Add(protocol.RestoreAllowFor), By: by}, Users: users}
	if err := r.Validate(); err != nil {
		return time.Time{}, err
	}
	return r.Until, save(state, r)
}

// Off hebt den Vermerk auf. Ohne gültigen Vermerk meldet es false und
// ändert nichts.
func Off(state, by string, now time.Time) (bool, error) {
	if ok, err := Active(state, now); err != nil || !ok {
		return false, err
	}
	r := record{RestoreAllow: protocol.RestoreAllow{SetAt: now.UTC(), By: by}}
	if err := r.Validate(); err != nil {
		return false, err
	}
	return true, save(state, r)
}

// Active meldet, ob der Vermerk jetzt gilt. Eine unlesbare Datei gilt als
// kein Vermerk, mit Fehler: lieber kein original als eines auf Verdacht.
func Active(state string, now time.Time) (bool, error) {
	_, ok, err := Users(state, now)
	return ok, err
}

// Users liefert die Zuordnung der Profile, solange der Vermerk gilt.
func Users(state string, now time.Time) (users map[string]string, ok bool, err error) {
	r, err := load(state)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if r.Validate() != nil || r.Until.IsZero() || now.Before(r.SetAt) || !now.Before(r.Until) {
		return nil, false, nil
	}
	return r.Users, true, nil
}

// Report meldet einen noch nicht gemeldeten Stand mit send und merkt sich
// den Erfolg. Ohne Datei oder schon gemeldet tut es nichts.
func Report(ctx context.Context, state string, send func(context.Context, protocol.RestoreAllow) error) error {
	r, err := load(state)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Reported {
		return nil
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if err := send(ctx, r.RestoreAllow); err != nil {
		return err
	}
	// Nur markieren, wenn inzwischen nichts Neues gesetzt wurde.
	cur, err := load(state)
	if err != nil || !cur.SetAt.Equal(r.SetAt) || !cur.Until.Equal(r.Until) {
		return err
	}
	cur.Reported = true
	return save(state, cur)
}

func writeAtomic(p string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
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
	return os.Rename(tmp.Name(), p)
}
