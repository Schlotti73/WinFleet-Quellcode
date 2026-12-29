package repo

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// manySnaps legt n Stände je PC an, die sich von Stand zu Stand etwas
// ändern; einige Dateien haben beide PCs.
func manySnaps(t *testing.T, s *Store, n int) map[backup.ID][]Snapshot {
	t.Helper()
	rnd := rand.New(rand.NewPCG(1, 2))
	out := map[backup.ID][]Snapshot{}
	for p, pc := range []backup.ID{pcA, pcB} {
		files := []file{{"gemeinsam.txt", text(1<<20, 3)}}
		for i := range 30 {
			files = append(files, file{fmt.Sprintf("datei-%d", i), random(2000+i, byte(100*p+i))})
		}
		for k := range n {
			for range 4 {
				i := 1 + rnd.IntN(30)
				files[i].data = fmt.Appendf(nil, "PC %d Stand %d Datei %d", p, k, i)
			}
			out[pc] = append(out[pc], run(t, s, pc, backup.ID{byte(p + 1), byte(k + 1)}, files))
		}
	}
	return out
}

func refsOf(t *testing.T, s *Store, pc backup.ID) map[backup.Hash]bool {
	t.Helper()
	rows, err := s.Index.r.QueryContext(ctx, `SELECT hash FROM refs WHERE pc = ?`, pc.String())
	must(t, err)
	defer rows.Close()
	out := map[backup.Hash]bool{}
	for rows.Next() {
		var b []byte
		must(t, rows.Scan(&b))
		out[backup.Hash(b)] = true
	}
	must(t, rows.Err())
	return out
}

func chunksOf(t *testing.T, s *Store, snaps []Snapshot) map[backup.Hash]bool {
	t.Helper()
	out := map[backup.Hash]bool{}
	for _, x := range snaps {
		for _, h := range x.Manifest {
			out[h] = true
		}
		_, err := eachChunk(ctx, s, x.Manifest, func(h backup.Hash) { out[h] = true })
		must(t, err)
	}
	return out
}

func recompute(t *testing.T, s *Store, pc backup.ID) error {
	t.Helper()
	tx, err := s.Index.w.BeginTx(ctx, nil)
	must(t, err)
	defer tx.Rollback()
	if err := s.recomputeRefs(ctx, tx, pc); err != nil {
		return err
	}
	return tx.Commit()
}

func TestRecomputeRefs(t *testing.T) {
	s, _, _ := newStore(t, true)
	snaps := manySnaps(t, s, 9)
	want, other := chunksOf(t, s, snaps[pcA]), refsOf(t, s, pcB)
	if !maps.Equal(refsOf(t, s, pcA), want) {
		t.Fatal("nach dem Abschluss")
	}
	// Fehlende und überzählige Einträge gleicht es aus, der andere PC bleibt.
	_, err := s.Index.w.Exec(`DELETE FROM refs WHERE pc = ? AND substr(hash, 1, 1) < x'60'`, pcA.String())
	must(t, err)
	_, err = s.Index.w.Exec(`INSERT INTO refs(hash, pc) VALUES(?, ?)`, make([]byte, 32), pcA.String())
	must(t, err)
	must(t, recompute(t, s, pcA))
	if !maps.Equal(refsOf(t, s, pcA), want) || !maps.Equal(refsOf(t, s, pcB), other) {
		t.Fatal("refs nach dem Angleichen falsch")
	}
	// Löschen lässt genau die Chunks der übrigen Stände.
	var ids []backup.ID
	for _, x := range snaps[pcA][:4] {
		ids = append(ids, x.ID)
	}
	must(t, s.DeleteSnapshots(ctx, ids, t0))
	want = chunksOf(t, s, snaps[pcA][4:])
	if got := refsOf(t, s, pcA); !maps.Equal(got, want) || !maps.Equal(refsOf(t, s, pcB), other) {
		t.Fatalf("nach dem Löschen %d statt %d", len(got), len(want))
	}
	// Ein Chunk, den die Prüfung aus dem Index nahm, bleibt vermerkt.
	last := snaps[pcA][8]
	var lost backup.Hash
	_, err = eachChunk(ctx, s, last.Manifest, func(h backup.Hash) { lost = h })
	must(t, err)
	_, err = s.Index.w.Exec(`DELETE FROM blobs WHERE hash = ?`, lost[:])
	must(t, err)
	must(t, recompute(t, s, pcA))
	if !refsOf(t, s, pcA)[lost] {
		t.Fatal("Chunk eines vorhandenen Stands nicht mehr vermerkt")
	}
	// Ein unlesbares Manifest bricht ab und ändert nichts.
	_, err = s.Index.w.Exec(`DELETE FROM blobs WHERE hash = ?`, last.Manifest[0][:])
	must(t, err)
	before := refsOf(t, s, pcA)
	if err := recompute(t, s, pcA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unlesbares Manifest: %v", err)
	}
	if !maps.Equal(refsOf(t, s, pcA), before) {
		t.Fatal("refs trotz Abbruch geändert")
	}
}

// liveBytes zählt wie die frühere Abfrage je Pack.
func TestLiveBytes(t *testing.T) {
	s, _, _ := newStore(t, true)
	snaps := manySnaps(t, s, 6)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snaps[pcA][0].ID, snaps[pcA][1].ID, snaps[pcB][3].ID}, t0))
	must(t, s.Index.AddPending(ctx, pcB, snaps[pcA][0].Manifest, t0))
	want := map[backup.ID]int64{}
	rows, err := s.Index.r.Query(`SELECT b.pack, SUM(b.length) FROM blobs b WHERE ` + liveExpr + ` GROUP BY b.pack`)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int64
		must(t, rows.Scan(&id, &n))
		pid, err := backup.ParseID(id)
		must(t, err)
		want[pid] = n
	}
	got, err := liveBytes(ctx, s.Index.r)
	must(t, err)
	if len(want) == 0 || !maps.Equal(got, want) {
		t.Fatalf("%v statt %v", got, want)
	}
}

// Fehlt ein Chunk, nennt die Strukturprüfung jeden Stand, der ihn nutzt, auch
// wenn sie ihn nur einmal nachschlägt; ein unlesbares Manifest hält die
// übrigen nicht auf.
func TestCheckStructureManySnapshots(t *testing.T) {
	s, _, _ := newStore(t, true)
	snaps := manySnaps(t, s, 6)
	shared := backup.Sum(text(1<<20, 3))
	other := refsOf(t, s, pcB)
	_, err := eachChunk(ctx, s, snaps[pcA][0].Manifest, func(h backup.Hash) {
		if other[h] {
			shared = h
		}
	})
	must(t, err)
	_, err = s.Index.w.Exec(`DELETE FROM blobs WHERE hash = ?`, shared[:])
	must(t, err)
	rep, err := s.CheckStructure(ctx, t0)
	must(t, err)
	if rep.Snapshots != 12 || len(rep.Damaged) != 12 || len(rep.BadFiles) != 0 {
		t.Fatalf("%d geprüft, %d beschädigt, %d unlesbar", rep.Snapshots, len(rep.Damaged), len(rep.BadFiles))
	}
	for _, d := range rep.Damaged {
		if d.Missing != 1 {
			t.Fatalf("Stand %s: %d fehlende Chunks", d.ID, d.Missing)
		}
	}
	// Manifest eines Stands zerstören: nur er kommt dazu.
	b, err := s.Index.Lookup(ctx, snaps[pcB][2].Manifest[0])
	must(t, err)
	flip(t, s.Repo.packPath(b.Pack), b.Offset+10)
	rep, err = s.CheckStructure(ctx, t0)
	must(t, err)
	if !slices.Equal(rep.BadFiles, []backup.ID{snaps[pcB][2].ID}) || rep.Snapshots != 12 {
		t.Fatalf("unlesbar: %v", rep.BadFiles)
	}
}

func TestEachManifestStops(t *testing.T) {
	s, _, _ := newStore(t, true)
	var mans [][]backup.Hash
	for _, x := range manySnaps(t, s, 6)[pcA] {
		mans = append(mans, x.Manifest)
	}
	stop := errors.New("genug")
	n := 0
	err := s.eachManifest(ctx, mans, func(int, []backup.Hash) {}, func(int, manifest.Header, error) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("%v nach %d", err, n)
	}
	c, cancel := context.WithCancel(ctx)
	err = s.eachManifest(c, mans, func(int, []backup.Hash) { cancel() }, func(int, manifest.Header, error) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("abgebrochen: %v", err)
	}
	if err := s.eachManifest(ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Der Neuaufbau ergibt denselben Index, auch wenn er mehrere Gruppen von
// Packs braucht, ein Chunk in zwei Packs liegt und Stände in der Karenz sind.
func TestRebuildManySnapshots(t *testing.T) {
	s, _, _ := newStore(t, true)
	snaps := manySnaps(t, s, 9)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snaps[pcA][0].ID, snaps[pcB][8].ID}, t0))
	for i := range 2 * rebuildGroup {
		pw, err := s.Repo.NewPack()
		must(t, err)
		raw := fmt.Appendf(nil, "einzeln %d", i/2) // je zwei Packs mit demselben Chunk
		_, err = pw.Add(BlobData, backup.Sum(raw), raw)
		must(t, err)
		_, err = pw.Finish()
		must(t, err)
	}
	_, err := s.Reconcile(ctx)
	must(t, err)
	want := dump(t, s.Index)
	rep, err := s.Rebuild(ctx)
	must(t, err)
	if rep.Snapshots != 16 || rep.Deleted != 2 || len(rep.DamagedPacks)+len(rep.DamagedSnapshots) != 0 {
		t.Fatalf("Bericht %+v", rep)
	}
	if dump(t, s.Index) != want {
		t.Fatal("Index nach dem Neuaufbau anders")
	}

	// Zerstörter Kopf eines Packs und unlesbares Manifest: beide gemeldet,
	// die übrigen Stände vollständig.
	victim := snaps[pcA][4]
	b, err := s.Index.Lookup(ctx, victim.Manifest[0])
	must(t, err)
	flip(t, s.Repo.packPath(b.Pack), 2)
	rep, err = s.Rebuild(ctx)
	must(t, err)
	if !slices.Equal(rep.DamagedPacks, []backup.ID{b.Pack}) || !slices.Contains(rep.DamagedSnapshots, victim.ID) || rep.Snapshots != 16 {
		t.Fatalf("Bericht %+v", rep)
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Rebuild(c); !errors.Is(err, context.Canceled) {
		t.Fatalf("abgebrochen: %v", err)
	}
}

// Stats rechnet wie die früheren Abfragen, auch mit ungenutzten Chunks und
// einem PC, der nur noch in refs steht.
func TestStatsMatchesQueries(t *testing.T) {
	s, _, _ := newStore(t, true)
	if st, err := s.Stats(ctx); err != nil || st.Snapshots != 0 || st.Stored != 0 || len(st.PCs) != 0 {
		t.Fatalf("leer: %+v, %v", st, err)
	}
	snaps := manySnaps(t, s, 6)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snaps[pcA][0].ID, snaps[pcA][1].ID}, t0))
	_, err := s.Index.w.Exec(`INSERT INTO refs(hash, pc) SELECT hash, ? FROM blobs WHERE substr(hash, 1, 1) < x'40'`, backup.ID{0xc}.String())
	must(t, err)
	got, err := s.Stats(ctx)
	must(t, err)
	var want Stats
	must(t, s.Index.r.QueryRow(`SELECT COUNT(*), SUM(size) FROM snapshots`).Scan(&want.Snapshots, &want.Logical))
	must(t, s.Index.r.QueryRow(`SELECT SUM(raw_size), SUM(length) FROM blobs`).Scan(&want.Unique, &want.Stored))
	for _, pc := range []backup.ID{pcA, pcB} {
		p := PCStats{PC: pc}
		must(t, s.Index.r.QueryRow(`SELECT COUNT(*), SUM(size) FROM snapshots WHERE pc = ?`, pc.String()).Scan(&p.Snapshots, &p.Logical))
		must(t, s.Index.r.QueryRow(`SELECT SUM(CASE WHEN n = 1 THEN length ELSE 0 END), SUM(CASE WHEN n > 1 THEN length ELSE 0 END) FROM (
			SELECT b.length, (SELECT COUNT(*) FROM refs o WHERE o.hash = r.hash) AS n
			FROM refs r JOIN blobs b ON b.hash = r.hash WHERE r.pc = ?)`, pc.String()).Scan(&p.Own, &p.Shared))
		want.PCs = append(want.PCs, p)
	}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Fatalf("\n%+v statt\n%+v", got, want)
	}
}
