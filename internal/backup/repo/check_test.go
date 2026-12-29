package repo

import (
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

func TestCheckSampleRotates(t *testing.T) {
	s, _, _ := newStore(t, true)
	for i := range 4 {
		run(t, s, pcA, backup.ID{byte(i + 1)}, []file{{"x", random(1<<20, byte(10+i))}})
	}
	all, _ := s.Repo.ListPacks()
	if len(all) != 4 {
		t.Fatalf("%d Packs", len(all))
	}
	seen := map[backup.ID]int{}
	for round := range 4 {
		rep, err := s.CheckSample(ctx, t0.Add(day*time.Duration(round)), 0.25)
		must(t, err)
		if rep.Packs != 1 || !rep.OK() {
			t.Fatalf("Runde %d: %+v", round, rep)
		}
		ids, err := scanIDs(must2(s.Index.r.QueryContext(ctx, `SELECT pack FROM checked ORDER BY at DESC, pack LIMIT 1`)))
		must(t, err)
		seen[ids[0]]++
	}
	if len(seen) != 4 {
		t.Fatalf("nicht jeder Pack an der Reihe: %v", seen)
	}
	if last, _, _ := s.LastChecks(ctx); !last.Equal(t0.Add(3 * day)) {
		t.Fatalf("letzte Stichprobe %v", last)
	}
}

func must2[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Ein verändertes Byte: Chunk aus dem Index, Stand beschädigt. Lädt ein
// Lauf denselben Inhalt wieder hoch, ist auch der alte Stand wieder lesbar.
func TestCheckFindsAndHeals(t *testing.T) {
	for _, enc := range []bool{true, false} {
		t.Run(fmt.Sprintf("verschlüsselt=%v", enc), func(t *testing.T) {
			s, _, _ := newStore(t, enc)
			files := []file{{"x", random(1<<20, 3)}, {"y", text(1<<20, 4)}}
			run(t, s, pcA, snap1, files)
			pack := onePack(t, s)
			flip(t, pack, packHeaderLen+4+recHeadLen+100)

			rep, err := s.CheckAll(ctx, t0)
			must(t, err)
			if rep.BadBlobs != 1 || len(rep.BadPacks) != 1 || len(rep.Damaged) != 1 || rep.Damaged[0].ID != snap1 || rep.Damaged[0].Missing != 1 {
				t.Fatalf("Befund %+v", rep)
			}
			// Eine zweite Prüfung findet nichts Neues, der Stand bleibt
			// beschädigt.
			rep, err = s.CheckAll(ctx, t0.Add(day))
			must(t, err)
			if rep.BadBlobs != 0 || len(rep.Damaged) != 1 || !rep.Damaged[0].Found.Equal(t0) {
				t.Fatalf("zweite Prüfung %+v", rep)
			}

			// Der PC hat die Datei noch: Der nächste Lauf lädt den Chunk neu.
			run(t, s, pcA, snap2, files)
			if d, _ := s.DamagedSnapshots(ctx); len(d) != 0 {
				t.Fatalf("nach dem Lauf noch beschädigt: %+v", d)
			}
			sameFiles(t, readFiles(t, s, snap1), files)
		})
	}
}

func TestCheckStructure(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, []file{{"a", random(1<<20, 1)}})
	before, _ := s.Repo.ListPacks()
	run(t, s, pcB, snap2, []file{{"b", random(1<<20, 2)}})
	after, _ := s.Repo.ListPacks()

	rep, err := s.CheckStructure(ctx, t0)
	must(t, err)
	if !rep.OK() || rep.Snapshots != 2 {
		t.Fatalf("gesundes Repository %+v", rep)
	}

	var lost backup.ID
	for _, id := range after {
		if !slices.Contains(before, id) {
			lost = id
		}
	}
	must(t, os.Remove(s.Repo.packPath(lost)))
	rep, err = s.CheckStructure(ctx, t0.Add(day))
	must(t, err)
	if !slices.Equal(rep.MissingPacks, []backup.ID{lost}) || len(rep.Damaged) != 1 || rep.Damaged[0].ID != snap2 || rep.Damaged[0].PC != pcB {
		t.Fatalf("fehlender Pack %+v", rep)
	}
	if _, st, _ := s.LastChecks(ctx); !st.Equal(t0.Add(day)) {
		t.Fatalf("letzte Strukturprüfung %v", st)
	}
	sameFiles(t, readFiles(t, s, snap1), []file{{"a", random(1<<20, 1)}})

	// Eine Pack-Datei ohne Eintrag wird nachgetragen.
	tx, _ := s.Index.w.BeginTx(ctx, nil)
	for _, q := range []string{`DELETE FROM blobs WHERE pack = ?`, `DELETE FROM checked WHERE pack = ?`, `DELETE FROM packs WHERE id = ?`} {
		_, err := tx.ExecContext(ctx, q, before[0].String())
		must(t, err)
	}
	must(t, tx.Commit())
	rep, err = s.CheckStructure(ctx, t0.Add(2*day))
	must(t, err)
	if !slices.Equal(rep.Reconciled, before) {
		t.Fatalf("nicht nachgetragen: %+v", rep)
	}
	sameFiles(t, readFiles(t, s, snap1), []file{{"a", random(1<<20, 1)}})
}
