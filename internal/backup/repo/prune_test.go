package repo

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

var (
	day   = 24 * time.Hour
	later = t0.Add(DefaultGrace + day) // nach der Karenz
)

// twoRuns: snap1 mit sample(), snap2 teilt text.txt und hat eigene Daten.
func twoRuns(t *testing.T, s *Store) {
	t.Helper()
	run(t, s, pcA, snap1, sample())
	run(t, s, pcA, snap2, []file{{"text.txt", text(3<<20, 2)}, {"neu.bin", random(1<<20, 7)}})
}

func prune(t *testing.T, s *Store, now time.Time) PruneReport {
	t.Helper()
	rep, err := s.Prune(ctx, PruneOptions{Now: now})
	must(t, err)
	return rep
}

func sameFiles(t *testing.T, got map[string][]byte, want []file) {
	t.Helper()
	for _, f := range want {
		if !bytes.Equal(got[f.name], f.data) {
			t.Fatalf("%s nicht wiederhergestellt", f.name)
		}
	}
}

func packCount(t *testing.T, s *Store) int {
	t.Helper()
	ids, err := s.Repo.ListPacks()
	must(t, err)
	return len(ids)
}

func TestDeleteAndUndelete(t *testing.T) {
	s, _, _ := newStore(t, true)
	twoRuns(t, s)
	before, _ := s.Stats(ctx)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snap1}, t0))

	if snaps, _ := s.Index.Snapshots(ctx, pcA); len(snaps) != 1 || snaps[0].ID != snap2 {
		t.Fatalf("Stände nach Löschen: %v", snaps)
	}
	if dels, _ := s.DeletedSnapshots(ctx); len(dels) != 1 || dels[0].ID != snap1 || !dels[0].Deleted.Equal(t0) {
		t.Fatalf("Karenz: %+v", dels)
	}
	if _, err := s.Repo.ReadSnapshot(snap1); !errors.Is(err, ErrNotFound) {
		t.Fatal("Datei des Stands noch unter snapshots/")
	}

	// Der Pack von snap1 enthält zufall.bin (ungenutzt) und text.txt (von
	// snap2 genutzt): umpacken, alten Pack vormerken.
	packs := packCount(t, s)
	rep := prune(t, s, t0)
	if rep.RepackedPacks != 1 || rep.Condemned != 1 || rep.DeletedPacks != 0 || rep.Pending.Snapshots != 1 {
		t.Fatalf("erstes Aufräumen %+v", rep)
	}
	if packCount(t, s) != packs+1 {
		t.Fatal("alter Pack schon gelöscht")
	}
	sameFiles(t, readFiles(t, s, snap2), []file{{"text.txt", text(3<<20, 2)}, {"neu.bin", random(1<<20, 7)}})

	// Rückgängig in der Karenz: alles wieder lesbar, der Pack frei.
	if _, err := s.UndeleteSnapshot(ctx, snap1); err != nil {
		t.Fatal(err)
	}
	sameFiles(t, readFiles(t, s, snap1), sample())
	rep = prune(t, s, later)
	if rep.Released != 1 || rep.DeletedPacks != 0 || len(rep.Purged) != 0 {
		t.Fatalf("nach Rückgängig %+v", rep)
	}
	sameFiles(t, readFiles(t, s, snap1), sample())
	after, _ := s.Stats(ctx)
	if after.Logical != before.Logical || after.Snapshots != 2 {
		t.Fatalf("Stand nach Rückgängig %+v, vorher %+v", after, before)
	}
}

func TestPruneAfterGrace(t *testing.T) {
	s, _, _ := newStore(t, false)
	twoRuns(t, s)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snap1}, t0))
	prune(t, s, t0)
	// Kurz vor Ende der Karenz bleibt alles.
	if rep := prune(t, s, t0.Add(DefaultGrace-time.Minute)); rep.DeletedPacks != 0 || len(rep.Purged) != 0 {
		t.Fatalf("vor Ende der Karenz %+v", rep)
	}
	packs := packCount(t, s)
	rep := prune(t, s, later)
	if len(rep.Purged) != 1 || rep.DeletedPacks != 1 || rep.Freed < 5<<20 || rep.Pending != (Pending{}) {
		t.Fatalf("nach der Karenz %+v", rep)
	}
	if packCount(t, s) != packs-1 {
		t.Fatal("Pack-Datei nicht gelöscht")
	}
	if files, _ := os.ReadDir(filepath.Join(s.Repo.Root(), "deleted")); len(files) != 0 {
		t.Fatal("Datei des Stands nicht gelöscht")
	}
	if _, err := s.UndeleteSnapshot(ctx, snap1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Rückgängig nach der Karenz: %v", err)
	}
	sameFiles(t, readFiles(t, s, snap2), []file{{"text.txt", text(3<<20, 2)}, {"neu.bin", random(1<<20, 7)}})

	// Gespeichert ist nur noch, was snap2 nutzt.
	st, _ := s.Stats(ctx)
	if st.Snapshots != 1 || st.Unique > 4<<20+1<<20 {
		t.Fatalf("Ersparnis nach dem Aufräumen %+v", st)
	}
	// Ein zweites Aufräumen findet nichts mehr.
	if rep := prune(t, s, later.Add(day)); rep.RepackedPacks+rep.Condemned+rep.DeletedPacks+rep.Synced != 0 {
		t.Fatalf("zweites Aufräumen %+v", rep)
	}
	// Index und Neuaufbau stimmen überein.
	want := dump(t, s.Index)
	x, err := OpenIndex(ctx, filepath.Join(t.TempDir(), "neu.db"), s.Repo.ID())
	must(t, err)
	defer x.Close()
	if _, err := NewStore(s.Repo, x).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, x); got != want {
		t.Fatalf("Neuaufbau anders:\n%s\nerwartet:\n%s", got, want)
	}
}

// Ein Lauf braucht einen Chunk, der in einem vorgemerkten Pack liegt: Er
// lädt ihn neu hoch, und das Löschen des alten Packs schadet ihm nicht.
func TestRunDuringGrace(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, []file{{"a.bin", random(2<<20, 3)}})
	run(t, s, pcA, snap2, []file{{"b.bin", random(1<<20, 4)}})
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snap1}, t0))
	if rep := prune(t, s, t0); rep.Condemned != 1 {
		t.Fatalf("%+v", rep)
	}
	// Derselbe Inhalt kommt von einem anderen PC wieder.
	data := random(2<<20, 3)
	sess := s.NewSession()
	hs, _, err := sess.PutStream(ctx, BlobData, bytes.NewReader(data))
	must(t, err)
	must(t, sess.Flush(ctx))
	if ok, _ := s.Index.Has(ctx, hs[0]); !ok {
		t.Fatal("neue Kopie nicht im Index")
	}
	run(t, s, pcB, snap3, []file{{"a.bin", data}})
	rep := prune(t, s, later)
	if rep.DeletedPacks != 1 {
		t.Fatalf("alter Pack nicht gelöscht: %+v", rep)
	}
	sameFiles(t, readFiles(t, s, snap3), []file{{"a.bin", data}})
}

// Abbruch zwischen Umbenennen und Index: Prune gleicht an, und ein Stand,
// dessen Datei unter snapshots/ liegt, verliert nie seine Chunks.
func TestSyncAfterCrash(t *testing.T) {
	s, _, _ := newStore(t, true)
	twoRuns(t, s)

	// Datei verschoben, Index noch nicht.
	must(t, os.MkdirAll(filepath.Join(s.Repo.Root(), "deleted"), 0o700))
	must(t, os.Rename(s.Repo.snapPath(snap2), s.Repo.deletedPath(snap2, t0)))
	rep := prune(t, s, t0)
	if rep.Synced != 1 || rep.Pending.Snapshots != 1 {
		t.Fatalf("Angleichen nach Löschen: %+v", rep)
	}

	// Rückgängig abgebrochen: Datei zurück, Index sagt gelöscht.
	must(t, os.Rename(s.Repo.deletedPath(snap2, t0), s.Repo.snapPath(snap2)))
	rep = prune(t, s, later)
	if rep.Synced != 1 || rep.DeletedPacks != 0 || len(rep.Purged) != 0 {
		t.Fatalf("Angleichen nach Rückgängig: %+v", rep)
	}
	sameFiles(t, readFiles(t, s, snap2), []file{{"text.txt", text(3<<20, 2)}, {"neu.bin", random(1<<20, 7)}})
	if snaps, _ := s.Index.Snapshots(ctx, pcA); len(snaps) != 2 {
		t.Fatalf("Stände: %d", len(snaps))
	}
}

func TestRebuildKeepsDeleted(t *testing.T) {
	s, _, _ := newStore(t, true)
	twoRuns(t, s)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{snap1}, t0))
	want := dump(t, s.Index)
	x, err := OpenIndex(ctx, filepath.Join(t.TempDir(), "neu.db"), s.Repo.ID())
	must(t, err)
	defer x.Close()
	s2 := NewStore(s.Repo, x)
	rep, err := s2.Rebuild(ctx)
	must(t, err)
	if rep.Snapshots != 1 || rep.Deleted != 1 {
		t.Fatalf("Bericht %+v", rep)
	}
	if got := dump(t, x); got != want {
		t.Fatalf("Neuaufbau anders:\n%s\nerwartet:\n%s", got, want)
	}
	if _, err := s2.UndeleteSnapshot(ctx, snap1); err != nil {
		t.Fatal(err)
	}
	sameFiles(t, readFiles(t, s2, snap1), sample())
}

// Ohne Schlüssel darf Prune nichts vormerken, was ein unlesbarer Stand
// nutzen könnte.
func TestPruneNeedsKey(t *testing.T) {
	s, _, _ := newStore(t, true)
	twoRuns(t, s)
	r, err := Open(s.Repo.Root(), nil)
	must(t, err)
	x, err := OpenIndex(ctx, filepath.Join(t.TempDir(), "leer.db"), r.ID())
	must(t, err)
	defer x.Close()
	if _, err := NewStore(r, x).Prune(ctx, PruneOptions{Now: later}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("ohne Schlüssel: %v", err)
	}
	if packCount(t, s) == 0 {
		t.Fatal("Packs gelöscht")
	}
}

// Kopf, Verzeichnis und Fuß ergeben mit den Datensätzen genau die Größe;
// ein ganz genutzter kleiner Pack wird nicht umgepackt.
func TestPackOverhead(t *testing.T) {
	for _, enc := range []bool{true, false} {
		s, _, _ := newStore(t, enc)
		run(t, s, pcA, snap1, []file{{"klein", []byte("Hallo")}})
		ids, _ := s.Repo.ListPacks()
		info, err := s.Repo.ScanPack(ids[0])
		must(t, err)
		var sum int64
		for _, b := range info.Blobs {
			sum += int64(b.Length)
		}
		if info.Size != packOverhead(len(info.Blobs), enc)+sum {
			t.Fatalf("verschlüsselt=%v: Größe %d, Verwaltung %d, Datensätze %d", enc, info.Size, packOverhead(len(info.Blobs), enc), sum)
		}
		if rep := prune(t, s, t0); rep.RepackedPacks != 0 || rep.Condemned != 0 {
			t.Fatalf("ganz genutzter Pack umgepackt: %+v", rep)
		}
	}
}
