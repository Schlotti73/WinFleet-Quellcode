package restorejob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var snapID = backup.ID{0xaa, 1}

const job = "0123456789abcdef0123456789abcdef"

// fakeSource ist ein Server im Speicher.
type fakeSource struct {
	list   []byte
	chunks map[backup.Hash][]byte
	loads  int
	listFn func(n int, w io.Writer) error // n: der wievielte Abruf
	lists  int
	chunk  func(h backup.Hash) ([]byte, error)
}

func (f *fakeSource) RestoreList(_ context.Context, _ string, w io.Writer) error {
	f.lists++
	if f.listFn != nil {
		return f.listFn(f.lists, w)
	}
	_, err := w.Write(f.list)
	return err
}

func (f *fakeSource) RestoreChunk(_ context.Context, _, hash string) ([]byte, error) {
	f.loads++
	h, err := backup.ParseHash(hash)
	if err != nil {
		return nil, err
	}
	if f.chunk != nil {
		return f.chunk(h)
	}
	return f.chunks[h], nil
}

// build schreibt eine Liste; content liefert den Inhalt je Datei-ID.
func build(t *testing.T, f *fakeSource, content map[uint64][]byte, entries ...manifest.Entry) {
	t.Helper()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snapID, PC: backup.ID{1}, Created: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	f.chunks = map[backup.Hash][]byte{}
	for _, e := range entries {
		if e.Kind == manifest.File {
			data := content[e.ID]
			e.Size = int64(len(data))
			c := chunker.New(bytes.NewReader(data))
			for {
				b, err := c.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				h := backup.Sum(b)
				f.chunks[h] = bytes.Clone(b)
				e.Chunks = append(e.Chunks, h)
			}
		}
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.list = buf.Bytes()
}

func newRunner(t *testing.T, f *fakeSource) *Runner {
	return &Runner{Source: f, Root: filepath.Join(t.TempDir(), FolderName),
		ClaimRoot: func(p string) error { return os.MkdirAll(p, 0o700) },
		Free:      func(string) (uint64, error) { return 1 << 40, nil },
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		GiveUp:    time.Hour, Wait: func(context.Context, time.Duration) error { return nil }}
}

func params(entry uint64) protocol.BackupRestoreParams {
	return protocol.BackupRestoreParams{Snapshot: snapID.String(), Entry: entry, Mode: protocol.RestoreFolder}
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func want(t *testing.T, path, content string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != content {
		t.Errorf("%s: %d Byte, %v", path, len(b), err)
	}
}

func sample(t *testing.T, f *fakeSource) time.Time {
	mt := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	build(t, f, map[uint64][]byte{3: []byte("eins"), 5: []byte("aux"), 8: []byte("eins")},
		manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Daten", ModTime: mt.UnixNano()},
		manifest.Entry{ID: 3, Parent: 2, Kind: manifest.File, Name: "a.txt", ModTime: mt.UnixNano()},
		manifest.Entry{ID: 4, Parent: 2, Kind: manifest.Hardlink, Name: "b.txt", Link: 3},
		manifest.Entry{ID: 5, Parent: 2, Kind: manifest.File, Name: "aux.txt"},
		manifest.Entry{ID: 6, Parent: 2, Kind: manifest.Symlink, Name: "weg", Target: `C:\Windows`},
		manifest.Entry{ID: 7, Parent: 2, Kind: manifest.File, Name: "leer"},
		manifest.Entry{ID: 8, Parent: 2, Kind: manifest.File, Name: "gleich.txt"})
	return mt
}

func TestRestoreFolder(t *testing.T) {
	f := &fakeSource{}
	mt := sample(t, f)
	r := newRunner(t, f)
	d, err := r.Run(context.Background(), job, params(2))
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(r.Root, snapID.String(), "C", "Daten")
	want(t, filepath.Join(base, "a.txt"), "eins")
	want(t, filepath.Join(base, "b.txt"), "eins")
	want(t, filepath.Join(base, "_aux.txt"), "aux")
	want(t, filepath.Join(base, "leer"), "")
	want(t, filepath.Join(base, "gleich.txt"), "eins")
	for _, p := range []string{base, filepath.Join(base, "a.txt")} {
		if fi, err := os.Stat(p); err != nil || !fi.ModTime().Equal(mt) {
			t.Errorf("Zeit von %s: %v %v", p, fi.ModTime(), err)
		}
	}
	a, _ := os.Stat(filepath.Join(base, "a.txt"))
	b, _ := os.Stat(filepath.Join(base, "b.txt"))
	if !os.SameFile(a, b) {
		t.Error("Hardlink nicht als Hardlink angelegt")
	}
	if _, err := os.Lstat(filepath.Join(base, "weg")); !errors.Is(err, os.ErrNotExist) {
		t.Error("Verknüpfung angelegt")
	}
	// Der doppelte Inhalt kommt nur einmal über das Netz.
	if f.loads != 2 || d.Files != 5 || d.Dirs != 2 || d.Bytes != 11 || d.Loaded != 7 || d.SkippedCount != 1 || d.RenamedCount != 1 {
		t.Errorf("Daten: %+v, %d Abrufe", d, f.loads)
	}
	if _, err := os.Stat(filepath.Join(r.Root, workName)); !errors.Is(err, os.ErrNotExist) {
		t.Error("Arbeitsordner liegt noch da")
	}

	// Noch einmal: nichts laden, nichts ändern; Fehlendes kommt dazu.
	os.Remove(filepath.Join(base, "_aux.txt"))
	f.loads = 0
	if d, err = r.Run(context.Background(), job, params(2)); err != nil || f.loads != 1 || d.Files != 1 || d.Existing != 4 || d.Dirs != 0 {
		t.Errorf("Fortsetzen: %+v %v, %d Abrufe", d, err, f.loads)
	}
}

// Was schon da ist, wird nie überschrieben, und ein Hardlink zeigt nie auf
// fremden Inhalt.
func TestRestoreKeepsExisting(t *testing.T) {
	f := &fakeSource{}
	sample(t, f)
	r := newRunner(t, f)
	base := filepath.Join(r.Root, snapID.String(), "C", "Daten")
	if err := os.MkdirAll(filepath.Join(base, "leer"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(base, "a.txt"), []byte("mein"), 0o600) // gleiche Größe, anderer Inhalt
	d, err := r.Run(context.Background(), job, params(2))
	if code(err) != protocol.ErrCodeRestoreIncomplete || d.FailedCount != 2 {
		t.Fatalf("%+v %v", d, err)
	}
	want(t, filepath.Join(base, "a.txt"), "mein")
	want(t, filepath.Join(base, "b.txt"), "eins")
	want(t, filepath.Join(base, "gleich.txt"), "eins")
}

func TestRestoreBadServer(t *testing.T) {
	ctx := context.Background()
	t.Run("abgeschnittene Liste kommt neu", func(t *testing.T) {
		f := &fakeSource{}
		sample(t, f)
		f.listFn = func(n int, w io.Writer) error {
			b := f.list
			if n == 1 {
				b = b[:len(b)-20]
			}
			_, err := w.Write(b)
			return err
		}
		if d, err := newRunner(t, f).Run(ctx, job, params(2)); err != nil || d.Files != 5 || f.lists != 2 {
			t.Errorf("%+v %v", d, err)
		}
	})
	t.Run("falsche Listen", func(t *testing.T) {
		f := &fakeSource{}
		sample(t, f)
		good := string(f.list)
		for name, list := range map[string]string{
			"leer":              "",
			"anderer Stand":     strings.ReplaceAll(good, snapID.String(), backup.ID{0xbb}.String()),
			"Pfad nach oben":    strings.ReplaceAll(good, `"a.txt"`, `".."`),
			"Trenner im Namen":  strings.ReplaceAll(good, `"a.txt"`, `"..\\..\\Windows\\x"`),
			"unbekanntes Feld":  strings.ReplaceAll(good, `"name":"a.txt"`, `"name":"a.txt","ziel":"C:\\x"`),
			"Bezeichnung hoch":  strings.ReplaceAll(good, `"C:"`, `".."`),
			"anderer Eintrag 9": good,
		} {
			f.list = []byte(list)
			f.lists = 0
			r := newRunner(t, f)
			entry := uint64(2)
			if strings.HasSuffix(name, "9") {
				entry = 9
			}
			if _, err := r.Run(ctx, job, params(entry)); err == nil || f.lists != 3 {
				t.Errorf("%s: %v nach %d Abrufen", name, err, f.lists)
			}
			if ents, _ := os.ReadDir(r.Root); len(ents) != 0 {
				t.Errorf("%s: etwas geschrieben: %v", name, ents)
			}
		}
	})
	t.Run("falscher Chunk", func(t *testing.T) {
		f := &fakeSource{}
		sample(t, f)
		f.chunk = func(h backup.Hash) ([]byte, error) {
			if h == backup.Sum([]byte("aux")) {
				return []byte("böse"), nil
			}
			return f.chunks[h], nil
		}
		r := newRunner(t, f)
		d, err := r.Run(ctx, job, params(2))
		if code(err) != protocol.ErrCodeRestoreIncomplete || d.FailedCount != 1 || d.Files != 4 {
			t.Errorf("%+v %v", d, err)
		}
		if _, err := os.Stat(filepath.Join(r.Root, snapID.String(), "C", "Daten", "_aux.txt")); err == nil {
			t.Error("Datei mit falschem Inhalt angelegt")
		}
	})
}

func TestRestoreLimits(t *testing.T) {
	ctx := context.Background()
	f := &fakeSource{}
	sample(t, f)

	r := newRunner(t, f)
	r.Free = func(string) (uint64, error) { return 100, nil }
	r.Reserve = 100
	if _, err := r.Run(ctx, job, params(2)); code(err) != protocol.ErrCodeBackupNoSpace {
		t.Errorf("Platz: %v", err)
	}
	r = newRunner(t, f)
	r.ClaimRoot = func(string) error { return errors.New("fremder Ordner") }
	if _, err := r.Run(ctx, job, params(2)); code(err) != protocol.ErrCodeIntegrity {
		t.Errorf("Ordner: %v", err)
	}
	// Wartung: Der Agent wartet, wie der Server es nennt, und gibt nach
	// GiveUp auf.
	var waited time.Duration
	busy := &client.APIError{Status: 409, RetryAfter: 300, APIError: protocol.APIError{Code: protocol.ErrCodeBackupBusy}}
	f.listFn = func(int, io.Writer) error { return busy }
	r = newRunner(t, f)
	r.Wait = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	if _, err := r.Run(ctx, job, params(2)); code(err) != protocol.ErrCodeDownload || waited < time.Hour || waited > 2*time.Hour {
		t.Errorf("Wartung: %v nach %s", err, waited)
	}
	// Auftrag beendet: sofort aufhören.
	f.listFn, f.lists = func(int, io.Writer) error {
		return &client.APIError{Status: 404, APIError: protocol.APIError{Code: protocol.ErrCodeRestoreJob}}
	}, 0
	if _, err := newRunner(t, f).Run(ctx, job, params(2)); code(err) != protocol.ErrCodeRestoreJob || f.lists != 1 {
		t.Errorf("Auftrag weg: %v", err)
	}
}
