package backuprepo

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// TestIndexSize ist der Index-Test der Ressourcenplanung (Projektplan): 25
// PCs mit je 42 Ständen und zusammen rund 8 Millionen Chunks, wie bei 4 TB.
//
//	WINFLEET_INDEXTEST=<leerer Ordner> go test ./internal/server/backuprepo -run TestIndexSize/Anlegen -v -timeout 0
//
// Danach die übrigen Schritte einzeln mit demselben Ordner. „Anlegen“ hebt
// Index und Stände auf, „Zurücksetzen“ stellt sie wieder her. Zum Probieren
// machen WINFLEET_INDEXTEST_PCS und WINFLEET_INDEXTEST_DIRS alles kleiner.
//
// Packs, Stände und Manifeste sind echt und verschlüsselt, der geprüfte Code
// ist unverändert. Nur der Inhalt der Dateien ist erfunden: Jeder Chunk hat
// 16 Byte statt rund 500 KB. Zeiten, die von der Menge der Daten abhängen
// (Umpacken), sind deshalb zu klein; die Zahl der Packs stimmt.
func TestIndexSize(t *testing.T) {
	base := os.Getenv("WINFLEET_INDEXTEST")
	if base == "" {
		t.Skip("nur mit WINFLEET_INDEXTEST=<Ordner>")
	}
	b := &indexBench{base: base, data: filepath.Join(base, "data"), pcs: envInt("WINFLEET_INDEXTEST_PCS", 25), dirs: envInt("WINFLEET_INDEXTEST_DIRS", 15_000)}
	t.Run("Anlegen", b.fill)
	t.Run("Zurücksetzen", b.reset)
	t.Run("Dienststart", b.startup)
	t.Run("Öffnen", b.open)
	t.Run("Abgleich", b.commit)
	t.Run("Kennzahlen", b.health)
	t.Run("Analyse", b.analyze)
	t.Run("Strukturprüfung", b.structure)
	t.Run("EinStand", b.deleteOne)
	t.Run("Packs", b.prune)
	t.Run("Aufräumen", b.cleanup)
	t.Run("StrukturTeil", b.structurePart)
	t.Run("NeuaufbauTeil", b.rebuildPart)
	t.Run("Neuaufbau", b.rebuild)
}

const (
	benchDaily   = 30
	benchEarlier = 12 // Stände früherer Monate
	benchSnaps   = benchDaily + 1 + benchEarlier
	benchPack    = 32 // Chunks je Pack: 16 MiB bei 512 KiB
	benchChanged = 0.0068
)

var (
	benchNow  = time.Date(2026, 12, 28, 20, 0, 0, 0, time.UTC)
	benchRule = Rules{Rule: func(backup.ID) retention.Rule {
		return retention.Rule{Daily: benchDaily, Monthly: benchEarlier + 2}
	}}
)

type indexBench struct {
	base, data string
	pcs, dirs  int
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

// benchTime liefert den Zeitpunkt des Stands n: erst die Monate, dann die Tage.
func benchTime(n int) time.Time {
	if n < benchEarlier {
		return time.Date(2025, 11, 15, 17, 0, 0, 0, time.UTC).AddDate(0, n, 0)
	}
	return benchNow.Add(-3*time.Hour).AddDate(0, 0, n-benchSnaps+1)
}

// lastRun ist der letzte Stand des ersten PCs, der noch nicht im Index steht:
// Mit ihm misst „Abgleich“ einen ganzen Lauf.
type lastRun struct {
	PC       backup.ID     `json:"pc"`
	Chunks   []backup.Hash `json:"chunks"` // in der Reihenfolge des Durchgangs
	Manifest []backup.Hash `json:"manifest"`
}

// timed misst einen Schritt samt dem höchsten Arbeitsspeicher des Prozesses.
func timed(t *testing.T, name string, limit time.Duration, f func() error) time.Duration {
	t.Helper()
	runtime.GC()
	stop, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var top uint64
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			top = max(top, privateBytes())
			select {
			case <-stop:
				peak <- top
				return
			case <-tick.C:
			}
		}
	}()
	start := time.Now()
	err := f()
	d := time.Since(start)
	close(stop)
	t.Logf("%-36s %10.1f s   Speicher %5d MB", name, d.Seconds(), <-peak>>20)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if limit > 0 && d > limit {
		t.Errorf("%s: %v, Grenzwert %v", name, d.Round(time.Second), limit)
	}
	return d
}

var procMem = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func privateBytes() uint64 {
	var c struct {
		cb, faults                                             uint32
		peakWS, ws, peakPaged, paged, peakNon, non, page, peak uintptr
		private                                                uintptr
	}
	c.cb = uint32(unsafe.Sizeof(c))
	if ok, _, _ := procMem.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c)), uintptr(c.cb)); ok == 0 {
		return 0
	}
	return uint64(c.private)
}

func (b *indexBench) store(t *testing.T) *repo.Store {
	t.Helper()
	s, _, rebuilt, err := Open(ctx, b.data)
	must(t, err)
	if rebuilt != nil {
		t.Fatal("Index wurde neu aufgebaut, erwartet war der vorhandene")
	}
	t.Cleanup(func() { s.Index.Close() })
	return s
}

// benchPC ist ein PC beim Anlegen.
type benchPC struct {
	b      *indexBench
	s      *repo.Store
	n      int
	id     backup.ID
	rnd    *rand.Rand
	files  []int   // Chunks je Datei, der Reihe nach
	first  []bool  // Datei beginnt einen Ordner
	owner  []int32 // Datei je Chunk
	mtime  []int64
	chunks []backup.Hash
	seq    uint64
	packs  []repo.PackInfo
}

func (p *benchPC) layout() {
	add := func(chunks int, first bool) {
		for range chunks {
			p.owner = append(p.owner, int32(len(p.files)))
		}
		p.files = append(p.files, chunks)
		p.first = append(p.first, first)
		p.mtime = append(p.mtime, benchTime(0).UnixNano()-p.rnd.Int64N(1e17))
	}
	for d := range p.b.dirs {
		for f := range 10 {
			add(1, f == 0)
		}
		if d%15 == 7 {
			add(50, false)
		}
		if d%3000 == 1500 {
			add(10_000, false)
		}
	}
	p.chunks = make([]backup.Hash, len(p.owner))
}

// store legt neue Inhalte für die Chunks an den Stellen at in Packs ab.
func (p *benchPC) store(at []int) error {
	raws := make([][]byte, len(at))
	for i, c := range at {
		p.seq++
		raw := make([]byte, 16)
		binary.BigEndian.PutUint64(raw, uint64(p.n+1))
		binary.BigEndian.PutUint64(raw[8:], p.seq)
		raws[i], p.chunks[c] = raw, backup.Sum(raw)
	}
	n := (len(at) + benchPack - 1) / benchPack
	infos, errs := make([]repo.PackInfo, n), make([]error, n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for k := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			pw, err := p.s.Repo.NewPack()
			if err != nil {
				errs[k] = err
				return
			}
			for i := k * benchPack; i < min(len(at), (k+1)*benchPack); i++ {
				if _, err := pw.Add(repo.BlobData, backup.Sum(raws[i]), raws[i]); err != nil {
					pw.Abort()
					errs[k] = err
					return
				}
			}
			infos[k], errs[k] = pw.Finish()
		})
	}
	wg.Wait()
	p.packs = append(p.packs, infos...)
	return errors.Join(errs...)
}

// change liefert die Stellen, die sich von einem Stand zum nächsten ändern:
// die Hälfte immer dieselben (Zwischenspeicher, Datenbanken), die andere
// jedes Mal andere, beide in Gruppen.
func (p *benchPC) change() []int {
	n := int(benchChanged * float64(len(p.chunks)))
	set := map[int]bool{}
	run := func(from, length int) {
		for i := from; i < min(from+length, len(p.chunks)); i++ {
			set[i] = true
		}
	}
	for i := range 10 {
		run(len(p.chunks)*(2*i+1)/20, n/20)
	}
	for range 40 {
		run(p.rnd.IntN(len(p.chunks)), n/80+1)
	}
	out := make([]int, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

func (p *benchPC) manifest(id backup.ID, created time.Time) (*bytes.Buffer, repo.Snapshot, error) {
	snap := repo.Snapshot{ID: id, PC: p.id, Created: created, Revision: 1}
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: p.id, Created: created})
	if err != nil {
		return nil, snap, err
	}
	const root = 1
	n := uint64(root)
	if err := w.Add(manifest.Entry{ID: root, Kind: manifest.Volume, Name: fmt.Sprintf("Volume{%d}", p.n), Label: "C:"}); err != nil {
		return nil, snap, err
	}
	names := []string{"Rechnung", "Protokoll", "IMG", "index", "Übersicht", "data", "Angebot", "cache", "module"}
	dir, at := uint64(0), 0
	for i, k := range p.files {
		n++
		if p.first[i] {
			dir = n
			if err := w.Add(manifest.Entry{ID: n, Parent: root, Kind: manifest.Dir, Name: fmt.Sprintf("PC %d Ordner %06d", p.n, i), ModTime: benchTime(0).UnixNano(), Attr: 16}); err != nil {
				return nil, snap, err
			}
			n++
		}
		size := int64(k) * 512 << 10
		if k == 1 {
			size = int64(1000 + i*7919%120_000)
		}
		err := w.Add(manifest.Entry{ID: n, Parent: dir, Kind: manifest.File, Name: fmt.Sprintf("%s %06d.dat", names[i%len(names)], i), Size: size,
			ModTime: p.mtime[i], Attr: 32, FileID: fmt.Sprintf("%016x", i*31), Chunks: p.chunks[at : at+k]})
		if err != nil {
			return nil, snap, err
		}
		snap.Files++
		snap.Size += size
		at += k
	}
	return &buf, snap, w.Close()
}

func (b *indexBench) fill(t *testing.T) {
	if _, err := os.Stat(filepath.Join(b.base, "sicher")); err == nil {
		t.Skip("schon angelegt")
	}
	must(t, datadir.Protect(b.data))
	_, code, err := Init(b.data, filepath.Join(b.base, "repo"), benchTime(0))
	must(t, err)
	_, err = VerifyCode(b.data, code)
	must(t, err)
	s, _, _, err := Open(ctx, b.data)
	must(t, err)
	defer s.Index.Close()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p(b.data, IndexFile))+"?_pragma=cache_size(-1000000)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(60000)&_txlock=immediate")
	must(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	// Die großen Transaktionen je PC und die Packs der Manifeste (über den
	// Store) schreiben beide in den Index und wechseln sich deshalb ab.
	var mu sync.RWMutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for n := range b.pcs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			start := time.Now()
			if err := b.fillPC(s, db, &mu, n); err != nil {
				t.Errorf("PC %d: %v", n+1, err)
				return
			}
			t.Logf("PC %d in %v", n+1, time.Since(start).Round(time.Second))
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	packs, _, blobs, err := s.Counts(ctx)
	must(t, err)
	_, err = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	must(t, err)
	fi, err := os.Stat(p(b.data, IndexFile))
	must(t, err)
	t.Logf("%d Packs, %d Chunks, backup.db %d MB", packs, blobs, fi.Size()>>20)
	must(t, db.Close())
	must(t, s.Index.Close())
	must(t, b.copyState(b.data, filepath.Join(b.base, "repo", "snapshots"), filepath.Join(b.base, "sicher.tmp"), filepath.Join(b.base, "sicher.tmp", "snapshots")))
	must(t, os.Rename(filepath.Join(b.base, "sicher.tmp"), filepath.Join(b.base, "sicher")))
}

func (b *indexBench) fillPC(s *repo.Store, db *sql.DB, mu *sync.RWMutex, n int) error {
	p := &benchPC{b: b, s: s, n: n, rnd: rand.New(rand.NewPCG(uint64(n), 1))}
	var err error
	if p.id, err = backup.NewID(); err != nil {
		return err
	}
	p.layout()
	all := make([]int, len(p.chunks))
	for i := range all {
		all[i] = i
	}
	if err := p.store(all); err != nil {
		return err
	}
	refs := map[backup.Hash]bool{}
	for _, h := range p.chunks {
		refs[h] = true
	}
	var snaps []repo.Snapshot
	for k := range benchSnaps {
		if k > 0 {
			at := p.change()
			if err := p.store(at); err != nil {
				return err
			}
			for _, c := range at {
				p.mtime[p.owner[c]] = benchTime(k).UnixNano()
			}
		}
		id, err := backup.NewID()
		if err != nil {
			return err
		}
		buf, snap, err := p.manifest(id, benchTime(k))
		if err != nil {
			return err
		}
		err = func() error {
			mu.RLock()
			defer mu.RUnlock()
			sess := s.NewSession()
			if snap.Manifest, _, err = sess.PutStream(ctx, repo.BlobManifest, buf); err != nil {
				sess.Abort()
				return err
			}
			return sess.Flush(ctx)
		}()
		if err != nil {
			return err
		}
		if n == 0 && k == benchSnaps-1 {
			j, err := json.Marshal(lastRun{PC: p.id, Chunks: p.chunks, Manifest: snap.Manifest})
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(b.base, "lauf.json"), j, 0o600); err != nil {
				return err
			}
			break
		}
		for _, h := range p.chunks {
			refs[h] = true
		}
		for _, h := range snap.Manifest {
			refs[h] = true
		}
		if err := s.Repo.WriteSnapshot(snap); err != nil {
			return err
		}
		snaps = append(snaps, snap)
	}
	mu.Lock()
	defer mu.Unlock()
	return p.insert(db, refs, snaps)
}

// insert trägt Packs, Chunks, Nutzung und Stände eines PCs in einem Zug ein,
// nach Hash sortiert; einzeln wie im Betrieb dauerte das Stunden.
func (p *benchPC) insert(db *sql.DB, refs map[backup.Hash]bool, snaps []repo.Snapshot) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var blobs []repo.Blob
	for _, k := range p.packs {
		if _, err := tx.Exec(`INSERT INTO packs(id, size, encrypted, blobs) VALUES(?,?,?,?)`, k.ID.String(), k.Size, k.Encrypted, len(k.Blobs)); err != nil {
			return err
		}
		blobs = append(blobs, k.Blobs...)
	}
	slices.SortFunc(blobs, func(a, b repo.Blob) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	ins, err := tx.Prepare(`INSERT INTO blobs(hash, type, pack, idx, offset, length, raw_size) VALUES(?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, x := range blobs {
		if _, err := ins.Exec(x.Hash[:], x.Type, x.Pack.String(), x.Index, x.Offset, x.Length, x.RawSize); err != nil {
			return err
		}
	}
	hs := make([]backup.Hash, 0, len(refs))
	for h := range refs {
		hs = append(hs, h)
	}
	slices.SortFunc(hs, func(a, b backup.Hash) int { return bytes.Compare(a[:], b[:]) })
	ref, err := tx.Prepare(`INSERT INTO refs(hash, pc) VALUES(?,?)`)
	if err != nil {
		return err
	}
	defer ref.Close()
	for _, h := range hs {
		if _, err := ref.Exec(h[:], p.id.String()); err != nil {
			return err
		}
	}
	for _, x := range snaps {
		var man []byte
		for _, h := range x.Manifest {
			man = append(man, h[:]...)
		}
		if _, err := tx.Exec(`INSERT INTO snapshots(id, pc, created, revision, files, size, manifest) VALUES(?,?,?,?,?,?,?)`,
			x.ID.String(), x.PC.String(), x.Created.UnixMilli(), x.Revision, x.Files, x.Size, man); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// copyState kopiert Index und Stände. Packs bleiben liegen, denn sie kommen
// nur dazu; gelöscht werden sie erst nach der Karenz.
func (b *indexBench) copyState(fromData, fromSnaps, toData, toSnaps string) error {
	if err := os.MkdirAll(toSnaps, 0o700); err != nil {
		return err
	}
	src, err := os.Open(p(fromData, IndexFile))
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.Create(p(toData, IndexFile))
	if err != nil {
		return err
	}
	_, err = dst.ReadFrom(src)
	if err := errors.Join(err, dst.Close()); err != nil {
		return err
	}
	files, err := os.ReadDir(fromSnaps)
	if err != nil {
		return err
	}
	for _, f := range files {
		c, err := os.ReadFile(filepath.Join(fromSnaps, f.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(toSnaps, f.Name()), c, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (b *indexBench) reset(t *testing.T) {
	if os.Getenv("WINFLEET_INDEXTEST_RESET") == "" {
		t.Skip("nur mit WINFLEET_INDEXTEST_RESET=1")
	}
	for _, d := range []string{"snapshots", "deleted"} {
		dir := filepath.Join(b.base, "repo", d)
		must(t, os.RemoveAll(dir))
		must(t, os.MkdirAll(dir, 0o700))
	}
	for _, x := range []string{"-wal", "-shm"} {
		if err := os.Remove(p(b.data, IndexFile) + x); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	safe := filepath.Join(b.base, "sicher")
	must(t, b.copyState(safe, filepath.Join(safe, "snapshots"), b.data, filepath.Join(b.base, "repo", "snapshots")))
}

func (b *indexBench) startup(t *testing.T) {
	first := func(probs []Problem) error {
		for _, x := range probs {
			return errors.New(x.String())
		}
		return nil
	}
	timed(t, "Prüfung vor dem Dienststart", 5*time.Second, func() error { return first(StartupCheck(b.data)) })
	timed(t, "Rechte prüfen, nebenher", 0, func() error { return first(ProtectRepo(b.data)) })
}

func (b *indexBench) open(t *testing.T) {
	timed(t, "Öffnen", 15*time.Second, func() error {
		s, _, _, err := Open(ctx, b.data)
		if err != nil {
			return err
		}
		return s.Index.Close()
	})
}

func (b *indexBench) commit(t *testing.T) {
	s := b.store(t)
	j, err := os.ReadFile(filepath.Join(b.base, "lauf.json"))
	must(t, err)
	var l lastRun
	must(t, json.Unmarshal(j, &l))
	var missing []backup.Hash
	// Wie backuprun.Have, mit einem Pack je Abgleich; ohne den Weg über HTTP.
	timed(t, "Abgleich", 3*time.Minute, func() error {
		for part := range slices.Chunk(l.Chunks, benchPack) {
			got, err := s.Index.HaveFor(ctx, l.PC, part)
			if err != nil {
				return err
			}
			var have []backup.Hash
			for i, ok := range got {
				if ok {
					have = append(have, part[i])
				} else {
					missing = append(missing, part[i])
				}
			}
			if err := s.Index.AddPending(ctx, l.PC, have, benchNow); err != nil {
				return err
			}
		}
		return nil
	})
	t.Logf("%d Chunks, davon %d neu", len(l.Chunks), len(missing))
	// Die neuen Chunks liegen vom Anlegen her schon in Packs.
	must(t, s.Index.AddPending(ctx, l.PC, append(missing, l.Manifest...), benchNow))
	timed(t, "Abschluss", 3*time.Minute, func() error {
		_, _, err := s.CommitAs(ctx, l.PC, l.Manifest, benchNow)
		return err
	})
}

// evict wirft den Index aus dem Dateicache, wie nach dem Einschalten des
// Servers: Öffnen ohne Zwischenspeicher leert ihn, solange niemand sonst die
// Datei offen hat.
func (b *indexBench) evict(t *testing.T) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(p(b.data, IndexFile))
	must(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_NO_BUFFERING, 0)
	must(t, err)
	must(t, windows.CloseHandle(h))
}

func (b *indexBench) health(t *testing.T) {
	if os.Getenv("WINFLEET_INDEXTEST_COLD") != "" {
		b.evict(t)
	}
	s := b.store(t)
	timed(t, "Kennzahlen", time.Minute, func() error { return UpdateHealth(ctx, b.data, s, benchNow) })
	h, err := LoadHealth(b.data)
	must(t, err)
	t.Logf("%d Stände, %d Packs, %d Chunks, %d PCs", h.Stats.Snapshots, h.Packs, h.Blobs, len(h.Stats.PCs))
}

func (b *indexBench) analyze(t *testing.T) {
	s := b.store(t)
	pcs, err := s.Index.Snapshots(ctx, backup.ID{})
	must(t, err)
	timed(t, "analyze ohne PC", 2*time.Minute, func() error { _, _, err := s.Index.Usage(ctx); return err })
	timed(t, "analyze, Teil für einen PC", 2*time.Minute, func() error { _, err := Analyze(ctx, s, pcs[0].PC); return err })
}

func (b *indexBench) structure(t *testing.T) {
	s := b.store(t)
	timed(t, "Strukturprüfung", 2*time.Hour, func() error {
		rep, err := Check(ctx, s, CheckStructure, 0, benchNow)
		if err == nil && !rep.OK() {
			err = errors.New("Befund: " + CheckSummary(rep))
		}
		return err
	})
}

// dropping liefert die Stände, die das Aufräumen löschen wird, je PC.
func dropping(t *testing.T, s *repo.Store) [][]backup.ID {
	t.Helper()
	all, err := s.Index.Snapshots(ctx, backup.ID{})
	must(t, err)
	byPC := map[backup.ID][]retention.Snap{}
	for _, x := range all {
		byPC[x.PC] = append(byPC[x.PC], retention.Snap{ID: x.ID, Created: x.Created})
	}
	var out [][]backup.ID
	for pc, snaps := range byPC {
		if _, drop := retention.Select(snaps, benchRule.Rule(pc), time.UTC); len(drop) > 0 {
			out = append(out, drop)
		}
	}
	slices.SortFunc(out, func(a, b []backup.ID) int { return cmp.Compare(a[0].String(), b[0].String()) })
	return out
}

func (b *indexBench) deleteOne(t *testing.T) {
	s := b.store(t)
	drop := dropping(t, s)
	if len(drop) == 0 {
		t.Fatal("nichts zu löschen")
	}
	d := timed(t, "Löschen bei einem PC", 0, func() error { return s.DeleteSnapshots(ctx, drop[0], benchNow) })
	t.Logf("%d Stände, hochgerechnet auf %d PCs %v", len(drop[0]), b.pcs, (d * time.Duration(b.pcs)).Round(time.Second))
}

// prune misst den Teil des Aufräumens nach dem Löschen der Stände; er läuft
// einmal für alle PCs. Mit „EinStand“ davor ergibt sich das ganze Aufräumen.
func (b *indexBench) prune(t *testing.T) {
	s := b.store(t)
	var rep repo.PruneReport
	timed(t, "Packs umpacken und vormerken", 0, func() error {
		var err error
		rep, err = s.Prune(ctx, repo.PruneOptions{Now: benchNow})
		return err
	})
	t.Log(CleanupReport{PruneReport: rep}.Summary())
}

// structurePart bricht die Strukturprüfung nach zwei Minuten ab und rechnet
// hoch. Jeder Stand macht dieselbe Arbeit; der Anfang (Packs auflisten) zählt
// mit und macht die Hochrechnung eher zu hoch.
func (b *indexBench) structurePart(t *testing.T) {
	s := b.store(t)
	all, err := s.Index.Snapshots(ctx, backup.ID{})
	must(t, err)
	part, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var n int
	d := timed(t, "Strukturprüfung, Teil", 0, func() error {
		rep, err := Check(part, s, CheckStructure, 0, benchNow)
		n = rep.Snapshots
		if part.Err() != nil {
			return nil
		}
		return err
	})
	if n > 0 {
		t.Logf("%d von %d Ständen, hochgerechnet %v", n, len(all), (d / time.Duration(n) * time.Duration(len(all))).Round(time.Second))
	}
}

// rebuildPart misst den ersten Teil des Neuaufbaus, die Packs: Verzeichnisse
// lesen und in den vollen Index eintragen. Beim Neuaufbau wächst er erst,
// die Hochrechnung ist also eine Obergrenze. Der zweite Teil liest alle
// Stände wie das Löschen eines Stands. Danach zurücksetzen.
func (b *indexBench) rebuildPart(t *testing.T) {
	s := b.store(t)
	ids, err := s.Repo.ListPacks()
	must(t, err)
	const n = 4000
	step := len(ids)/n + 1
	var infos []repo.PackInfo
	scan := timed(t, "Verzeichnisse lesen, Teil", 0, func() error {
		for i := 0; i < len(ids); i += step {
			info, err := s.Repo.ScanPack(ids[i])
			if err != nil {
				return err
			}
			infos = append(infos, info)
		}
		return nil
	})
	for i := range infos {
		infos[i].ID, err = backup.NewID()
		must(t, err)
		for k := range infos[i].Blobs {
			h := &infos[i].Blobs[k].Hash
			*h = backup.Sum(append([]byte("neu"), h[:]...))
		}
	}
	add := timed(t, "Packs eintragen, Teil", 0, func() error {
		for _, x := range infos {
			if err := s.Index.AddPack(ctx, x); err != nil {
				return err
			}
		}
		return nil
	})
	all := time.Duration(len(ids))
	k := time.Duration(len(infos))
	t.Logf("%d von %d Packs, hochgerechnet: lesen %v, eintragen %v", k, all, (scan / k * all).Round(time.Second), (add / k * all).Round(time.Second))
}

func (b *indexBench) cleanup(t *testing.T) {
	s := b.store(t)
	n := 0
	for _, x := range dropping(t, s) {
		n += len(x)
	}
	t.Logf("%d Stände fallen weg", n)
	var rep CleanupReport
	timed(t, "Aufräumen", 30*time.Minute, func() error {
		var err error
		rep, err = Cleanup(ctx, s, benchRule, benchNow, time.UTC)
		return err
	})
	t.Log(rep.Summary())
	if len(rep.Damaged) > 0 || len(rep.Deleted) != n {
		t.Errorf("%d beschädigt, %d gelöscht statt %d", len(rep.Damaged), len(rep.Deleted), n)
	}
}

func (b *indexBench) rebuild(t *testing.T) {
	c, err := LoadConfig(b.data)
	must(t, err)
	r, err := openRepo(b.data, c)
	must(t, err)
	path := filepath.Join(b.base, "neu", IndexFile)
	must(t, os.MkdirAll(filepath.Dir(path), 0o700))
	// Die Packs kommen einzeln in den Index, die Stände in einem Zug; der
	// letzte neue Pack trennt also beide Teile.
	pctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		start, last := time.Now(), 0
		for {
			select {
			case <-pctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
			db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path+".neu")+"?mode=ro&_pragma=busy_timeout(5000)")
			if err != nil {
				continue
			}
			n := 0
			if db.QueryRow(`SELECT COUNT(*) FROM packs`).Scan(&n) == nil && n != last {
				last = n
				fmt.Printf("  %v: %d Packs\n", time.Since(start).Round(time.Second), n)
			}
			db.Close()
		}
	}()
	timed(t, "Neuaufbau", 8*time.Hour, func() error {
		rep, err := rebuildIndex(ctx, r, path)
		if err == nil && (len(rep.DamagedPacks) > 0 || len(rep.DamagedSnapshots) > 0) {
			err = fmt.Errorf("%d Packs und %d Stände beschädigt", len(rep.DamagedPacks), len(rep.DamagedSnapshots))
		}
		t.Logf("%d Packs, %d Chunks, %d Stände", rep.Packs, rep.Blobs, rep.Snapshots)
		return err
	})
	cancel()
	<-done
	fi, err := os.Stat(path)
	must(t, err)
	t.Logf("backup.db %d MB", fi.Size()>>20)
}
