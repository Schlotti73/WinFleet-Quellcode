package repo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

var (
	ctx   = context.Background()
	t0    = time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC)
	pcA   = backup.ID{0xa}
	pcB   = backup.ID{0xb}
	snap1 = backup.ID{1}
	snap2 = backup.ID{2}
	snap3 = backup.ID{3}
)

func random(n int, seed byte) []byte {
	var s [32]byte
	s[0] = seed
	b := make([]byte, n)
	rand.NewChaCha8(s).Read(b)
	return b
}

// text liefert gut komprimierbare Daten.
func text(n int, seed byte) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "Zeile %d von Datei %d: Wartungsfenster, Ausnahmen, Neustart.\n", i, seed)
	}
	return b.Bytes()[:n]
}

type file struct {
	name string
	data []byte
}

func newStore(t *testing.T, encrypt bool) (*Store, Key, string) {
	t.Helper()
	dir := t.TempDir()
	r, key, code, err := Init(filepath.Join(dir, "repo"), t0)
	if err != nil {
		t.Fatal(err)
	}
	r.Encrypt = encrypt
	x, err := OpenIndex(ctx, filepath.Join(dir, "backup.db"), r.ID())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.Close() })
	return NewStore(r, x), key, code
}

// run sichert Dateien wie ein Sicherungslauf: Chunks ablegen, Manifest
// schreiben und ablegen, Stand abschließen.
func run(t *testing.T, s *Store, pc, id backup.ID, files []file) Snapshot {
	t.Helper()
	sess := s.NewSession()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: t0})
	if err != nil {
		t.Fatal(err)
	}
	must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "D:"}))
	must(t, w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Daten"}))
	for i, f := range files {
		hs, size, err := sess.PutStream(ctx, BlobData, bytes.NewReader(f.data))
		must(t, err)
		must(t, w.Add(manifest.Entry{ID: uint64(3 + i), Parent: 2, Kind: manifest.File, Name: f.name, Size: size, Chunks: hs}))
	}
	must(t, w.Close())
	man, _, err := sess.PutStream(ctx, BlobManifest, &buf)
	must(t, err)
	must(t, sess.Flush(ctx))
	snap, err := s.Commit(ctx, man)
	must(t, err)
	return snap
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// readFiles stellt alle Dateien eines Stands wieder her.
func readFiles(t *testing.T, s *Store, id backup.ID) map[string][]byte {
	t.Helper()
	snap, err := s.Repo.ReadSnapshot(id)
	must(t, err)
	mr, err := manifest.NewReader(s.Open(ctx, snap.Manifest))
	must(t, err)
	out := map[string][]byte{}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		must(t, err)
		if e.Kind == manifest.File {
			b, err := io.ReadAll(s.Open(ctx, e.Chunks))
			must(t, err)
			out[e.Name] = b
		}
	}
}

func sample() []file {
	return []file{
		{"zufall.bin", random(5<<20, 1)},
		{"text.txt", text(3<<20, 2)},
		{"klein.txt", []byte("Hallo")},
		{"leer.txt", nil},
	}
}

func TestInitOpenKeys(t *testing.T) {
	s, key, code := newStore(t, true)
	root := s.Repo.Root()
	if _, err := Open(root, &key); err != nil {
		t.Fatal(err)
	}
	wrong := key
	wrong[0] ^= 1
	if _, err := Open(root, &wrong); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("falscher Schlüssel: %v", err)
	}
	if len(code) != 39 || strings.Count(code, "-") != 7 {
		t.Fatalf("Code %q nicht in 8 Gruppen zu 4", code)
	}
	// Klein geschrieben, mit Leerzeichen statt Bindestrichen: geht auch.
	loose := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	_, k2, err := OpenWithCode(root, loose)
	if err != nil || k2 != key {
		t.Fatalf("Code: %v", err)
	}
	must(t, s.Repo.VerifyCode(code))
	bad := []byte(code)
	if bad[0] == '0' {
		bad[0] = '1'
	} else {
		bad[0] = '0'
	}
	if _, _, err := OpenWithCode(root, string(bad)); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("falscher Code: %v", err)
	}
	if _, _, err := OpenWithCode(root, "ABCD"); err == nil {
		t.Fatal("kurzer Code angenommen")
	}
	if _, _, _, err := Init(root, t0); err == nil {
		t.Fatal("Init in vollem Ordner")
	}
	if _, err := Open(t.TempDir(), nil); !errors.Is(err, ErrNotRepo) {
		t.Fatalf("leerer Ordner: %v", err)
	}
	x, err := OpenIndex(ctx, filepath.Join(t.TempDir(), "x.db"), backup.ID{7})
	must(t, err)
	must(t, x.Close())
}

func TestRoundTripAndDedup(t *testing.T) {
	for _, enc := range []bool{true, false} {
		t.Run(fmt.Sprintf("verschlüsselt=%v", enc), func(t *testing.T) {
			s, _, _ := newStore(t, enc)
			files := sample()
			run(t, s, pcA, snap1, files)
			got := readFiles(t, s, snap1)
			for _, f := range files {
				if !bytes.Equal(got[f.name], f.data) {
					t.Fatalf("%s nicht gleich", f.name)
				}
			}
			before, err := s.Stats(ctx)
			must(t, err)

			// Zweiter Stand: eine Datei in der Mitte geändert. Neu sind nur
			// wenige Chunks und das Manifest.
			changed := sample()
			mid := len(changed[0].data) / 2
			changed[0].data = append(append(slices.Clone(changed[0].data[:mid]), "neu"...), changed[0].data[mid:]...)
			run(t, s, pcA, snap2, changed)
			after, err := s.Stats(ctx)
			must(t, err)
			if grown := after.Unique - before.Unique; grown > 3<<20 {
				t.Fatalf("zweiter Stand belegt %d KiB neu", grown>>10)
			}
			if !bytes.Equal(readFiles(t, s, snap2)["zufall.bin"], changed[0].data) {
				t.Fatal("geänderte Datei nicht gleich")
			}
			if after.Snapshots != 2 || after.Logical != 2*before.Logical+3 {
				t.Fatalf("Stände %d, logisch %d", after.Snapshots, after.Logical)
			}
			if f := after.DedupFactor(); f < 1.5 {
				t.Fatalf("Faktor der Deduplizierung %.2f", f)
			}
			if c := after.CompressionSaving(); c < 0.2 {
				t.Fatalf("Kompression spart nur %.0f %%", 100*c)
			}
			t.Logf("logisch %d KiB, nach Deduplizierung %d KiB (%.1f×), gespeichert %d KiB (−%.0f %%)",
				after.Logical>>10, after.Unique>>10, after.DedupFactor(), after.Stored>>10, 100*after.CompressionSaving())
		})
	}
}

func TestStatsPerPC(t *testing.T) {
	s, _, _ := newStore(t, true)
	shared := random(2<<20, 9)
	run(t, s, pcA, snap1, []file{{"gemeinsam", shared}, {"a", random(1<<20, 10)}})
	run(t, s, pcB, snap2, []file{{"gemeinsam", shared}, {"b", random(3<<20, 11)}})
	st, err := s.Stats(ctx)
	must(t, err)
	if len(st.PCs) != 2 {
		t.Fatalf("%d PCs", len(st.PCs))
	}
	a, b := st.PCs[0], st.PCs[1]
	if a.Shared != b.Shared || a.Shared < 2<<20 || a.Shared > 2<<20+64<<10 {
		t.Fatalf("gemeinsam: %d und %d", a.Shared, b.Shared)
	}
	if a.Own >= b.Own || a.Own < 1<<20 {
		t.Fatalf("eigen: %d und %d", a.Own, b.Own)
	}
	if sum := a.Own + b.Own + a.Shared; sum != st.Stored {
		t.Fatalf("eigen und gemeinsam %d, gespeichert %d", sum, st.Stored)
	}
}

func TestPutRejectsWrongHash(t *testing.T) {
	s, _, _ := newStore(t, true)
	sess := s.NewSession()
	defer sess.Abort()
	if _, err := sess.Put(ctx, BlobData, backup.Sum([]byte("a")), []byte("b")); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("falscher Hash: %v", err)
	}
	if _, err := sess.Put(ctx, BlobData, backup.Sum(make([]byte, 3<<20)), make([]byte, 3<<20)); err == nil {
		t.Fatal("zu großer Chunk angenommen")
	}
}

func TestCommitRequiresChunks(t *testing.T) {
	s, _, _ := newStore(t, true)
	var buf bytes.Buffer
	w, _ := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap1, PC: pcA, Created: t0})
	must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "v"}))
	must(t, w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.File, Name: "f", Size: 5, Chunks: []backup.Hash{backup.Sum([]byte("fehlt"))}}))
	must(t, w.Close())
	sess := s.NewSession()
	man, _, err := sess.PutStream(ctx, BlobManifest, &buf)
	must(t, err)
	must(t, sess.Flush(ctx))
	if _, err := s.Commit(ctx, man); err == nil || !strings.Contains(err.Error(), "fehlen") {
		t.Fatalf("Stand mit fehlendem Chunk: %v", err)
	}
	if ids, _ := s.Repo.ListSnapshots(); len(ids) != 0 {
		t.Fatal("Datei des Stands trotzdem geschrieben")
	}
	run(t, s, pcA, snap2, sample())
	snap, _ := s.Repo.ReadSnapshot(snap2)
	if _, err := s.Commit(ctx, snap.Manifest); err == nil {
		t.Fatal("Stand zweimal abgeschlossen")
	}
}

func onePack(t *testing.T, s *Store) string {
	t.Helper()
	ids, err := s.Repo.ListPacks()
	must(t, err)
	if len(ids) == 0 {
		t.Fatal("kein Pack")
	}
	return s.Repo.packPath(ids[0])
}

func flip(t *testing.T, path string, off int64) {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	if off < 0 {
		off += int64(len(b))
	}
	b[off] ^= 0x40
	must(t, os.WriteFile(path, b, 0o600))
}

func TestTamperDetected(t *testing.T) {
	for _, enc := range []bool{true, false} {
		t.Run(fmt.Sprintf("verschlüsselt=%v", enc), func(t *testing.T) {
			s, _, _ := newStore(t, enc)
			run(t, s, pcA, snap1, []file{{"x", random(1<<20, 3)}})
			snap, _ := s.Repo.ReadSnapshot(snap1)
			mr, err := manifest.NewReader(s.Open(ctx, snap.Manifest))
			must(t, err)
			mr.Next()
			mr.Next()
			e, err := mr.Next()
			must(t, err)
			// Ein Byte in den Nutzdaten des ersten Datensatzes.
			flip(t, onePack(t, s), packHeaderLen+4+recHeadLen+100)
			_, err = s.Load(ctx, e.Chunks[0])
			if !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrHashMismatch) {
				t.Fatalf("veränderter Chunk: %v", err)
			}
			flip(t, s.Repo.snapPath(snap1), -5)
			if _, err := s.Repo.ReadSnapshot(snap1); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("veränderter Stand: %v", err)
			}
		})
	}
}

func TestReadWithoutKey(t *testing.T) {
	s, _, _ := newStore(t, false)
	run(t, s, pcA, snap1, sample())
	// Unverschlüsselt (S13): lesbar ohne Schlüssel.
	r, err := Open(s.Repo.Root(), nil)
	must(t, err)
	if r.Encrypt {
		t.Fatal("ohne Schlüssel soll verschlüsselt geschrieben werden")
	}
	s2 := NewStore(r, s.Index)
	if !bytes.Equal(readFiles(t, s2, snap1)["text.txt"], sample()[1].data) {
		t.Fatal("ohne Schlüssel nicht lesbar")
	}
	if _, err := r.NewPack(); err != nil {
		t.Fatal(err)
	}

	enc, _, _ := newStore(t, true)
	run(t, enc, pcA, snap1, sample())
	r, err = Open(enc.Repo.Root(), nil)
	must(t, err)
	if _, err := r.ReadSnapshot(snap1); !errors.Is(err, ErrNoKey) {
		t.Fatalf("verschlüsselter Stand ohne Schlüssel: %v", err)
	}
	r.Encrypt = true
	if _, err := r.NewPack(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("verschlüsselter Pack ohne Schlüssel: %v", err)
	}
}

// dump liefert den ganzen Index als Text, zum Vergleich.
func dump(t *testing.T, x *Index) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT id, size, encrypted, blobs FROM packs ORDER BY id`,
		`SELECT hex(hash), type, pack, idx, offset, length, raw_size FROM blobs ORDER BY hash`,
		`SELECT id, pc, created, revision, files, size, hex(manifest) FROM snapshots ORDER BY id`,
		`SELECT hex(hash), pc FROM refs ORDER BY hash, pc`,
		`SELECT id, pc, created, revision, files, size, hex(manifest), deleted FROM deleted ORDER BY id`,
	} {
		rows, err := x.r.QueryContext(ctx, q)
		must(t, err)
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			must(t, rows.Scan(ptrs...))
			fmt.Fprintln(&b, vals...)
		}
		must(t, rows.Err())
		rows.Close()
	}
	return b.String()
}

// Index aus den Packs neu aufbauen (Probe B1).
func TestRebuild(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, sample())
	run(t, s, pcB, snap2, []file{{"b", random(2<<20, 5)}, {"text.txt", text(3<<20, 2)}})
	_, err := s.RemovePath(ctx, snap1, `D:\Daten\klein.txt`)
	must(t, err)
	want := dump(t, s.Index)
	wantStats, _ := s.Stats(ctx)

	// Neuer, leerer Index, etwa nach einem Restore des Servers (I2).
	x, err := OpenIndex(ctx, filepath.Join(t.TempDir(), "neu.db"), s.Repo.ID())
	must(t, err)
	defer x.Close()
	s2 := NewStore(s.Repo, x)
	rep, err := s2.Rebuild(ctx)
	must(t, err)
	if rep.Snapshots != 2 || len(rep.DamagedPacks) != 0 || len(rep.DamagedSnapshots) != 0 {
		t.Fatalf("Bericht %+v", rep)
	}
	if got := dump(t, x); got != want {
		t.Fatalf("Index nach Neuaufbau anders:\n%s\nerwartet:\n%s", got, want)
	}
	gotStats, _ := s2.Stats(ctx)
	if fmt.Sprint(gotStats) != fmt.Sprint(wantStats) {
		t.Fatalf("Ersparnis %+v, erwartet %+v", gotStats, wantStats)
	}
	// Ein zweiter Neuaufbau über den vorhandenen Index ergibt dasselbe.
	_, err = s2.Rebuild(ctx)
	must(t, err)
	if dump(t, x) != want {
		t.Fatal("zweiter Neuaufbau anders")
	}
	// Index eines anderen Repositorys wird abgewiesen.
	if _, err := OpenIndex(ctx, s.Index.path, backup.ID{9}); !errors.Is(err, ErrIndexMismatch) {
		t.Fatalf("fremder Index: %v", err)
	}
}

func TestRebuildDamagedPack(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, []file{{"a", random(3<<20, 6)}})
	// Den letzten Datensatz und das Verzeichnis abschneiden, als wäre der
	// Pack beim Schreiben unterbrochen worden.
	p := onePack(t, s)
	id, _ := backup.ParseID(strings.TrimSuffix(filepath.Base(p), ".pack"))
	info, err := s.Repo.ScanPack(id)
	must(t, err)
	last := info.Blobs[len(info.Blobs)-1]
	must(t, os.Truncate(p, last.Offset+10))

	rep, err := s.Rebuild(ctx)
	must(t, err)
	if len(rep.DamagedPacks) != 1 || rep.Blobs != len(info.Blobs)-1 {
		t.Fatalf("Bericht %+v, erwartet %d Blobs", rep, len(info.Blobs)-1)
	}
	if len(rep.DamagedSnapshots) != 1 {
		t.Fatalf("Stand mit fehlendem Chunk nicht gemeldet: %+v", rep)
	}
}

func TestReconcile(t *testing.T) {
	s, _, _ := newStore(t, true)
	pw, err := s.Repo.NewPack()
	must(t, err)
	data := []byte("ohne Index")
	_, err = pw.Add(BlobData, backup.Sum(data), data)
	must(t, err)
	info, err := pw.Finish()
	must(t, err)
	added, err := s.Reconcile(ctx)
	must(t, err)
	if len(added) != 1 || added[0] != info.ID {
		t.Fatalf("nachgetragen: %v", added)
	}
	got, err := s.Load(ctx, backup.Sum(data))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("nach Reconcile: %v", err)
	}
}

// Pfad aus einem Stand entfernen (Probe B1, I20).
func TestRemovePath(t *testing.T) {
	s, _, _ := newStore(t, true)
	secret := random(1<<20, 8)
	files := append(sample(), file{"geheim.key", secret})
	run(t, s, pcA, snap1, files)
	run(t, s, pcA, snap3, files)
	before, _ := s.Repo.ReadSnapshot(snap1)

	st, err := s.RemovePath(ctx, snap1, `d:\daten\GEHEIM.KEY`)
	must(t, err)
	if st.Files != 1 || st.Bytes != int64(len(secret)) {
		t.Fatalf("entfernt: %+v", st)
	}
	after, _ := s.Repo.ReadSnapshot(snap1)
	if after.Revision != 2 || after.Files != before.Files-1 || after.Size != before.Size-int64(len(secret)) {
		t.Fatalf("Stand danach: %+v", after)
	}
	got := readFiles(t, s, snap1)
	if _, ok := got["geheim.key"]; ok || !bytes.Equal(got["text.txt"], files[1].data) {
		t.Fatal("Pfad nicht entfernt oder anderes verändert")
	}
	rows, _ := s.Index.Snapshots(ctx, pcA)
	if rows[0].Revision != 2 && rows[1].Revision != 2 {
		t.Fatal("Index nicht aktualisiert")
	}

	// Noch in snap3: Die Chunks des Schlüssels gelten weiter als genutzt.
	// Erst wenn sie aus allen Ständen weg sind, zählen sie nicht mehr.
	refs := func() int {
		var n int
		must(t, s.Index.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM refs WHERE pc = ?`, pcA.String()).Scan(&n))
		return n
	}
	withSecret := refs()
	_, err = s.RemovePath(ctx, snap3, `D:\Daten\geheim.key`)
	must(t, err)
	if refs() >= withSecret {
		t.Fatal("Chunks des entfernten Pfads gelten noch als genutzt")
	}

	if _, err := s.RemovePath(ctx, snap1, `D:\Daten\geheim.key`); !errors.Is(err, ErrPathNotFound) {
		t.Fatalf("zweites Entfernen: %v", err)
	}
	if s2, _ := s.Repo.ReadSnapshot(snap1); s2.Revision != 2 {
		t.Fatal("Revision trotz Fehler erhöht")
	}
}

// Ein Pack mit zerstörtem Kopf, etwa nach einem Fehler der Platte, darf
// weder den Neuaufbau noch das Öffnen verhindern (Befund aus dem Pilot).
// Gelöscht wird er nicht: Ist er wieder lesbar, kommt er zurück.
func TestUnreadablePackHeader(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, []file{{"a", random(3<<20, 6)}})
	broken := onePack(t, s)
	id, _ := backup.ParseID(strings.TrimSuffix(filepath.Base(broken), ".pack"))
	run(t, s, pcB, snap2, []file{{"b", random(3<<20, 7)}})
	good, err := os.ReadFile(broken)
	must(t, err)
	must(t, os.WriteFile(broken, append(make([]byte, 4096), good[4096:]...), 0o600))

	rep, err := s.Rebuild(ctx)
	must(t, err)
	if !slices.Equal(rep.DamagedPacks, []backup.ID{id}) || rep.Packs != 1 {
		t.Fatalf("Bericht %+v", rep)
	}
	if !slices.Equal(rep.DamagedSnapshots, []backup.ID{snap1}) {
		t.Errorf("beschädigte Stände: %v", rep.DamagedSnapshots)
	}
	if got := readFiles(t, s, snap2); !bytes.Equal(got["b"], random(3<<20, 7)) {
		t.Error("unbeschädigter Stand nicht lesbar")
	}
	if added, err := s.Reconcile(ctx); err != nil || len(added) != 0 {
		t.Errorf("Abgleich: %v %v", added, err)
	}
	if _, err := s.Prune(ctx, PruneOptions{Now: t0.Add(DefaultGrace * 10)}); err != nil {
		t.Errorf("Aufräumen: %v", err)
	}
	if rep, err := s.CheckStructure(ctx, t0); err != nil || !slices.Equal(rep.BadPacks, []backup.ID{id}) {
		t.Errorf("Strukturprüfung: %+v %v", rep, err)
	}
	if _, err := os.Stat(broken); err != nil {
		t.Errorf("Pack gelöscht: %v", err)
	}
	must(t, os.WriteFile(broken, good, 0o600))
	if added, err := s.Reconcile(ctx); err != nil || !slices.Equal(added, []backup.ID{id}) {
		t.Errorf("Abgleich nach der Reparatur: %v %v", added, err)
	}
}
