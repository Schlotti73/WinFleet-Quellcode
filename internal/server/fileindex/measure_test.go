package fileindex

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// TestMeasure misst das Fertig-Kriterium von A4 mit einer Million Einträgen
// und 42 Ständen (WINFLEET_MEASURE=1). Zwei Stände gehen den ganzen Weg über
// das Manifest, die übrigen mit je 10.000 geänderten Dateien kommen direkt in
// die Datei, damit die Messung etwa eine Minute dauert.
func TestMeasure(t *testing.T) {
	if os.Getenv("WINFLEET_MEASURE") == "" {
		t.Skip("nur mit WINFLEET_MEASURE=1")
	}
	const dirs, perDir, snaps = 100_000, 9, 42
	e := newTester(t)
	pc, _ := backup.NewID()
	step := func(name string, limit time.Duration, fn func()) {
		start := time.Now()
		fn()
		d := time.Since(start)
		t.Logf("%-44s %8.0f ms", name, float64(d.Microseconds())/1000)
		if limit > 0 && d > limit {
			t.Errorf("%s: %v, erlaubt %v", name, d, limit)
		}
	}
	names := []string{"Rechnung", "Protokoll", "IMG_", "index", "Übersicht", "data", "Angebot", "cache", "module"}
	exts := []string{".docx", ".pdf", ".jpg", ".js", ".xlsx", ".bin", ".pdf", ".tmp", ".dll"}
	write := func(day int) {
		var buf bytes.Buffer
		id, _ := backup.NewID()
		w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: t0.AddDate(0, 0, day)})
		e.must(err)
		n := uint64(0)
		add := func(parent uint64, kind manifest.Kind, name string, mtime int64) uint64 {
			n++
			m := manifest.Entry{ID: n, Parent: parent, Kind: kind, Name: name, ModTime: mtime}
			if kind == manifest.Volume {
				m.Label, m.ModTime = "C:", 0
			}
			e.must(w.Add(m))
			return n
		}
		root := add(0, manifest.Volume, "Volume{c}", 0)
		var a, b uint64
		for i := range dirs {
			if i%2000 == 0 {
				a = add(root, manifest.Dir, fmt.Sprintf("Bereich %03d", i/2000), 1)
			}
			if i%50 == 0 {
				b = add(a, manifest.Dir, fmt.Sprintf("Projekt %05d", i/50), 1)
			}
			d := add(b, manifest.Dir, fmt.Sprintf("Ordner %06d", i), 1)
			for j := range perDir {
				m := int64(1)
				if (i+day)%100 == 0 {
					m = int64(2 + day)
				}
				add(d, manifest.File, fmt.Sprintf("%s %06d%s", names[j], i*perDir+j, exts[j]), m)
			}
		}
		// Ein großer Ordner wie ein Bilderarchiv.
		big := add(root, manifest.Dir, "Z-Bilder", 1)
		for j := range 20_000 {
			add(big, manifest.File, fmt.Sprintf("Bild %06d.jpg", j), 1)
		}
		e.must(w.Close())
		sess := e.rs.NewSession()
		man, _, err := sess.PutStream(e.ctx, repo.BlobManifest, &buf)
		e.must(err)
		e.must(sess.Flush(e.ctx))
		_, err = e.rs.Commit(e.ctx, man)
		e.must(err)
	}
	for day := range 2 {
		write(day)
		e.must(e.x.Sync(e.ctx, e.rs))
		id, _, err := e.x.Next(e.ctx)
		e.must(err)
		step(fmt.Sprintf("Stand %d einlesen", day+1), 0, func() { e.must(e.x.Add(e.ctx, e.rs, id)) })
	}
	tx, err := e.x.w.Begin()
	e.must(err)
	var last backup.ID
	for day := 2; day < snaps; day++ {
		last, _ = backup.NewID()
		prev, seq := t0.AddDate(0, 0, day-1).UnixMilli(), t0.AddDate(0, 0, day).UnixMilli()
		_, err := tx.Exec(`INSERT INTO snaps VALUES(1, ?, ?, 1, 1, 1, ?, 1)`, seq, last.String(), seq)
		e.must(err)
		_, err = tx.Exec(`CREATE TEMP TABLE ch AS SELECT v.node FROM nodes n JOIN vers v ON v.pc = 1 AND v.node = n.id AND v.b = ?1 WHERE n.id % 1000 BETWEEN ?2 AND ?2 + 9 AND n.dir = 0`, int64(open), day*10)
		e.must(err)
		_, err = tx.Exec(`UPDATE vers SET b = ? WHERE pc = 1 AND b = ? AND node IN (SELECT node FROM ch)`, prev, int64(open))
		e.must(err)
		_, err = tx.Exec(`INSERT INTO vers SELECT 1, node, ?1, ?2, 3, ?1 % 1000, ?1 * 1000000, ?1, '' FROM ch`, seq, int64(open))
		e.must(err)
		_, err = tx.Exec(`DROP TABLE ch`)
		e.must(err)
	}
	e.must(tx.Commit())
	fi, _ := os.Stat(Path(e.data))
	t.Logf("files.db: %d MB", fi.Size()>>20)

	const click, search = 300 * time.Millisecond, 2 * time.Second
	folder := func(name string, path ...string) {
		step("Ordner "+name, click, func() {
			f, err := e.x.Folder(e.ctx, pc, last, path, 2000)
			e.must(err)
			if len(f.Entries) == 0 || f.Missing {
				t.Errorf("leer: %+v", f.Path)
			}
		})
	}
	folder("Volumes")
	folder("C:", "C:")
	folder("tief", "C:", "Bereich 020", "Projekt 00810", "Ordner 040523")
	folder("mit 20.000 Dateien", "C:", "Z-Bilder")
	step("Fassungen", click, func() {
		v, err := e.x.Versions(e.ctx, pc, []string{"C:", "Bereich 020", "Projekt 00810", "Ordner 040523", "Rechnung 364707.docx"})
		e.must(err)
		if len(v) == 0 {
			t.Error("keine Fassungen")
		}
	})
	find := func(name string, q Query, min int) {
		q.Limit = 500
		step("Suche "+name, search, func() {
			hits, _, err := e.x.Search(e.ctx, pc, q)
			e.must(err)
			if len(hits) < min {
				t.Errorf("%s: %d Treffer", name, len(hits))
			}
		})
	}
	find("selten", Query{Text: "364707"}, 1)
	find("nichts", Query{Text: "gibtesnicht"}, 0)
	find("häufig", Query{Text: "rechnung"}, 500)
	find("Muster", Query{Text: "*7*.docx"}, 500)
	find("im Ordner", Query{Text: "36470", Folder: []string{"C:", "Bereich 020"}}, 1)
	find("im Ordner, häufig, kein Treffer", Query{Text: "bild", Folder: []string{"C:", "Bereich 020"}}, 0)
	find("Zeitraum", Query{Text: "pdf", From: t0.AddDate(0, 0, 40), Changed: true}, 1)
	find("nur gelöschte, nichts", Query{Text: "protokoll", Deleted: true}, 0)
	find("nur gelöschte über alles", Query{Text: "*", Deleted: true}, 0)
	step("Stand löschen", 0, func() {
		tx, err := e.x.w.Begin()
		e.must(err)
		_, err = tx.Exec(`DELETE FROM snaps WHERE id = ?`, last.String())
		e.must(err)
		e.must(dropUnused(e.ctx, tx, 1))
		e.must(tx.Commit())
	})
}
