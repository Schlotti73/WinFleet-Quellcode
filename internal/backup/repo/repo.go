// Package repo ist das Repository der Datensicherung auf F: (S3) und sein
// Index backup.db (S12). Nur der Server nutzt es; die Agents haben keinen
// Schlüssel und kein Lesen (S7).
//
// Aufbau des Ordners:
//
//	winfleet-repo.json         Kennungsdatei: ID, Format, Chunker
//	keys/recovery.json         Schlüssel, verschlüsselt mit dem Wiederherstellungscode
//	keys/guardian.json         Schlüsselpaar für Guardian-Zertifikate, privat nur mit dem Code (I24)
//	packs/<2 Hex>/<ID>.pack    Packs, nur angehängt, nie verändert (pack.go)
//	snapshots/<ID>.snap        ein Stand je Datei (snapshot.go)
//	tmp/                       halb geschriebene Dateien
//
// Packs und Stände sind mit AES-256-GCM verschlüsselt, sofern die
// Verschlüsselung an ist (S13). Ein unverschlüsselter Pack lässt sich ohne
// Schlüssel lesen, sein Kopf sagt, welche Art er ist.
package repo

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
)

// Fehler, die Aufrufer unterscheiden müssen.
var (
	ErrNotRepo      = errors.New("kein WinFleet-Repository (Kennungsdatei fehlt)")
	ErrNoKey        = errors.New("verschlüsselte Daten, aber kein Schlüssel")
	ErrWrongKey     = errors.New("Schlüssel passt nicht zu diesem Repository")
	ErrWrongCode    = errors.New("Wiederherstellungscode falsch")
	ErrCorrupt      = errors.New("Daten im Repository beschädigt oder verändert")
	ErrNotFound     = errors.New("nicht gefunden")
	ErrHashMismatch = errors.New("Chunk passt nicht zu seinem Hash")
	ErrPathNotFound = errors.New("Pfad im Stand nicht gefunden")
)

const (
	configName   = "winfleet-repo.json"
	recoveryPath = "keys/recovery.json"
	formatV1     = 1
)

// config ist die Kennungsdatei. Der Server schreibt nur in einen Ordner, in
// dem sie mit der erwarteten ID liegt (S3).
type config struct {
	Format   int       `json:"format"`
	ID       backup.ID `json:"id"`
	Created  time.Time `json:"created"`
	ChunkMin int       `json:"chunk_min"`
	ChunkAvg int       `json:"chunk_avg"`
	ChunkMax int       `json:"chunk_max"`
	Gear     string    `json:"gear"`
}

// Repo ist ein geöffnetes Repository.
type Repo struct {
	root string
	cfg  config
	keys *keyring

	// Encrypt gilt für neu geschriebene Packs und Stände (S13). Vorgabe
	// beim Öffnen mit Schlüssel: an.
	Encrypt bool
}

// Init legt ein Repository in einem leeren oder fehlenden Ordner an und
// liefert Schlüssel und Wiederherstellungscode. Den Code speichert das
// Repository nicht.
func Init(root string, now time.Time) (*Repo, Key, string, error) {
	if entries, err := os.ReadDir(root); err == nil && len(entries) > 0 {
		return nil, Key{}, "", fmt.Errorf("Ordner %s ist nicht leer", root)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, Key{}, "", err
	}
	for _, d := range []string{"keys", "packs", "snapshots", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return nil, Key{}, "", err
		}
	}
	id, err := backup.NewID()
	if err != nil {
		return nil, Key{}, "", err
	}
	var key Key
	code := make([]byte, codeBytes)
	if _, err := rand.Read(key[:]); err != nil {
		return nil, Key{}, "", err
	}
	if _, err := rand.Read(code); err != nil {
		return nil, Key{}, "", err
	}
	r := &Repo{root: root, keys: &keyring{master: key, repoID: id}, Encrypt: true,
		cfg: config{Format: formatV1, ID: id, Created: now.UTC(),
			ChunkMin: chunker.MinSize, ChunkAvg: chunker.AvgSize, ChunkMax: chunker.MaxSize, Gear: chunker.GearVersion}}
	rf, err := wrapKey(r.keys, code)
	if err != nil {
		return nil, Key{}, "", err
	}
	// Die Kennungsdatei kommt zuletzt: Erst mit ihr gilt der Ordner als
	// Repository.
	if err := r.writeJSON(recoveryPath, rf); err != nil {
		return nil, Key{}, "", err
	}
	if _, err := r.writeGuardian(code); err != nil {
		return nil, Key{}, "", err
	}
	if err := r.writeJSON(configName, r.cfg); err != nil {
		return nil, Key{}, "", err
	}
	return r, key, formatCode(code), nil
}

// Open öffnet ein Repository. Ohne Schlüssel (key nil) lassen sich nur
// unverschlüsselte Packs und Stände lesen, und es wird unverschlüsselt
// geschrieben.
func Open(root string, key *Key) (*Repo, error) {
	r := &Repo{root: root}
	if err := r.readJSON(configName, &r.cfg); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotRepo
		}
		return nil, err
	}
	c := r.cfg
	if c.Format != formatV1 || c.ID.IsZero() {
		return nil, fmt.Errorf("Repository im Format %d, erwartet %d", c.Format, formatV1)
	}
	if c.ChunkMin != chunker.MinSize || c.ChunkAvg != chunker.AvgSize || c.ChunkMax != chunker.MaxSize || c.Gear != chunker.GearVersion {
		return nil, fmt.Errorf("Repository mit anderem Chunker (%d/%d/%d, %s) angelegt", c.ChunkMin, c.ChunkAvg, c.ChunkMax, c.Gear)
	}
	if key == nil {
		return r, nil
	}
	var rf recoveryFile
	if err := r.readJSON(recoveryPath, &rf); err != nil {
		return nil, err
	}
	k := &keyring{master: *key, repoID: c.ID}
	if err := checkKey(&rf, k); err != nil {
		return nil, err
	}
	r.keys = k
	r.Encrypt = true
	return r, nil
}

// OpenWithCode öffnet ein Repository mit dem Wiederherstellungscode statt
// des Schlüssels, etwa in winfleet-restore ohne Server (S14).
func OpenWithCode(root, code string) (*Repo, Key, error) {
	c, err := parseCode(code)
	if err != nil {
		return nil, Key{}, err
	}
	r, err := Open(root, nil)
	if err != nil {
		return nil, Key{}, err
	}
	var rf recoveryFile
	if err := r.readJSON(recoveryPath, &rf); err != nil {
		return nil, Key{}, err
	}
	key, err := unwrapKey(&rf, c, r.cfg.ID)
	if err != nil {
		return nil, Key{}, err
	}
	r2, err := Open(root, &key)
	return r2, key, err
}

// VerifyCode prüft einen eingegebenen Code (backup-repo verify-code, I10).
func (r *Repo) VerifyCode(code string) error {
	c, err := parseCode(code)
	if err != nil {
		return err
	}
	var rf recoveryFile
	if err := r.readJSON(recoveryPath, &rf); err != nil {
		return err
	}
	key, err := unwrapKey(&rf, c, r.cfg.ID)
	if err != nil {
		return err
	}
	return checkKey(&rf, &keyring{master: key, repoID: r.cfg.ID})
}

// ID liefert die ID des Repositorys.
func (r *Repo) ID() backup.ID { return r.cfg.ID }

// Root liefert den Ordner.
func (r *Repo) Root() string { return r.root }

// HasKey meldet, ob verschlüsselte Daten lesbar sind.
func (r *Repo) HasKey() bool { return r.keys != nil }

func (r *Repo) path(rel string) string { return filepath.Join(r.root, filepath.FromSlash(rel)) }

func (r *Repo) readJSON(rel string, v any) error {
	f, err := os.Open(r.path(rel))
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrCorrupt, rel, err)
	}
	return nil
}

func (r *Repo) writeJSON(rel string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return r.writeAtomic(rel, append(b, '\n'))
}

// writeAtomic schreibt erst nach tmp/, dann fsync und Umbenennen. Ein
// Absturz hinterlässt also nie eine halbe Datei unter dem echten Namen.
func (r *Repo) writeAtomic(rel string, data []byte) error {
	dst := r.path(rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(r.path("tmp"), "write-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
