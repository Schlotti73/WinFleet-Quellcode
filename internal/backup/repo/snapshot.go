package repo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Snapshot ist ein Stand. Er verweist auf sein Manifest, das wie eine Datei
// in Chunks gespeichert ist.
//
// Anders als Packs wird die Datei eines Stands ersetzt, wenn ein Pfad
// entfernt wird (I20). Jede neue Fassung hat eine höhere Revision; sie ist
// die Nonce, also wiederholt sich keine.
//
// Aufbau: Kopf (48 Byte) "WFSNAP" 0x00 0x01, Flags (Bit 0: verschlüsselt),
// 3 Byte frei, Revision (uint32), ID des Repositorys, ID des Stands. Danach
// JSON, verschlüsselt mit dem Kopf als zusätzlichen Daten, sonst gefolgt von
// SHA-256 über Kopf und JSON.
type Snapshot struct {
	ID       backup.ID     `json:"id"`
	PC       backup.ID     `json:"pc"`
	Created  time.Time     `json:"created"`
	Revision uint32        `json:"revision"`
	Files    int64         `json:"files"` // Dateien mit Inhalt
	Size     int64         `json:"size"`  // Summe ihrer Größen: „Daten in allen Ständen“
	Manifest []backup.Hash `json:"manifest"`
}

const (
	snapMagic     = "WFSNAP\x00\x01"
	snapHeaderLen = 8 + 1 + 3 + 4 + 16 + 16
	maxSnapFile   = 16 << 20
)

func (r *Repo) snapPath(id backup.ID) string {
	return filepath.Join(r.root, "snapshots", id.String()+".snap")
}

func snapHeader(flags byte, rev uint32, repoID, id backup.ID) []byte {
	h := make([]byte, 0, snapHeaderLen)
	h = append(h, snapMagic...)
	h = append(h, flags, 0, 0, 0)
	h = binary.BigEndian.AppendUint32(h, rev)
	h = append(h, repoID[:]...)
	return append(h, id[:]...)
}

// WriteSnapshot legt einen Stand ab oder ersetzt ihn durch eine Fassung mit
// höherer Revision.
func (r *Repo) WriteSnapshot(s Snapshot) error {
	if s.ID.IsZero() || s.PC.IsZero() || s.Revision == 0 || len(s.Manifest) == 0 {
		return errors.New("Stand unvollständig")
	}
	if old, err := r.ReadSnapshot(s.ID); err == nil {
		if s.Revision <= old.Revision {
			return fmt.Errorf("Stand %s: Revision %d nicht höher als %d", s.ID, s.Revision, old.Revision)
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if r.Encrypt && r.keys == nil {
		return ErrNoKey
	}
	body, err := json.Marshal(s)
	if err != nil {
		return err
	}
	var flags byte
	if r.Encrypt {
		flags = flagEncrypted
	}
	head := snapHeader(flags, s.Revision, r.cfg.ID, s.ID)
	out := slices.Clone(head)
	if r.Encrypt {
		out = r.keys.aead(labelSnapshot, s.ID).Seal(out, counterNonce(uint64(s.Revision)), body, head)
	} else {
		out = append(out, body...)
		sum := sha256.Sum256(out)
		out = append(out, sum[:]...)
	}
	return r.writeAtomic("snapshots/"+s.ID.String()+".snap", out)
}

// ReadSnapshot liest einen Stand.
func (r *Repo) ReadSnapshot(id backup.ID) (Snapshot, error) {
	return r.readSnapshotFile(r.snapPath(id), id)
}

func (r *Repo) readSnapshotFile(path string, id backup.ID) (Snapshot, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, fmt.Errorf("Stand %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return Snapshot{}, err
	}
	bad := func(what string) (Snapshot, error) {
		return Snapshot{}, fmt.Errorf("%w: Stand %s: %s", ErrCorrupt, id, what)
	}
	if len(b) < snapHeaderLen+sha256.Size || len(b) > maxSnapFile {
		return bad("Länge")
	}
	head := b[:snapHeaderLen]
	flags := head[8]
	if string(head[:8]) != snapMagic || flags&^flagEncrypted != 0 || !bytes.Equal(head[9:12], []byte{0, 0, 0}) ||
		!bytes.Equal(head[16:32], r.cfg.ID[:]) || !bytes.Equal(head[32:48], id[:]) {
		return bad("Kopf")
	}
	rev := binary.BigEndian.Uint32(head[12:])
	var body []byte
	if flags&flagEncrypted != 0 {
		if r.keys == nil {
			return Snapshot{}, ErrNoKey
		}
		body, err = r.keys.aead(labelSnapshot, id).Open(nil, counterNonce(uint64(rev)), b[snapHeaderLen:], head)
		if err != nil {
			return bad("lässt sich nicht entschlüsseln")
		}
	} else {
		n := len(b) - sha256.Size
		if sum := sha256.Sum256(b[:n]); !bytes.Equal(sum[:], b[n:]) {
			return bad("Prüfsumme")
		}
		body = b[snapHeaderLen:n]
	}
	var s Snapshot
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return bad(err.Error())
	}
	if s.ID != id || s.Revision != rev || s.PC.IsZero() || len(s.Manifest) == 0 {
		return bad("Inhalt passt nicht zum Kopf")
	}
	return s, nil
}

// ListSnapshots liefert die IDs aller Stände, sortiert.
func (r *Repo) ListSnapshots() ([]backup.ID, error) {
	files, err := os.ReadDir(filepath.Join(r.root, "snapshots"))
	if err != nil {
		return nil, err
	}
	var out []backup.ID
	for _, f := range files {
		name, ok := strings.CutSuffix(f.Name(), ".snap")
		if !ok {
			continue
		}
		if id, err := backup.ParseID(name); err == nil {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, func(a, b backup.ID) int { return bytes.Compare(a[:], b[:]) })
	return out, nil
}
