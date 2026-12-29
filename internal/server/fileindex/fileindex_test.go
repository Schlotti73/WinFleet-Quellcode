package fileindex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

type tester struct {
	*testing.T
	ctx  context.Context
	data string
	rs   *repo.Store
	x    *Index
}

func newTester(t *testing.T) *tester {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	r, _, _, err := repo.Init(filepath.Join(base, "repo"), t0)
	if err != nil {
		t.Fatal(err)
	}
	ix, err := repo.OpenIndex(ctx, filepath.Join(base, "backup.db"), r.ID())
	if err != nil {
		t.Fatal(err)
	}
	e := &tester{T: t, ctx: ctx, data: base, rs: repo.NewStore(r, ix)}
	if e.x, err = Open(ctx, base, r.ID()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.x.Close(); ix.Close() })
	return e
}

func (e *tester) must(err error) {
	e.Helper()
	if err != nil {
		e.Fatal(err)
	}
}

// file ist eine Datei im Modell; dir: ein Ordner.
type file struct {
	dir     bool
	content string
	mtime   int64
	link    string // Hardlink auf diesen Pfad
}

type tree map[string]file // Pfad mit \, etwa C:\a\b

// linked: p ist ein Hardlink, dessen Datei es im Baum gibt.
func (t tree) linked(p string) bool {
	to := t[t[p].link]
	return t[p].link != "" && to.content != "" && to.link == "" && !to.dir
}

// commit schreibt den Baum als Stand.
func (e *tester) commit(pc backup.ID, at time.Time, files tree) backup.ID {
	e.Helper()
	id, _ := backup.NewID()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: at})
	e.must(err)
	sess := e.rs.NewSession()
	ids := map[string]uint64{}
	n := uint64(0)
	kids := map[string][]string{}
	for p := range files {
		up := ""
		if i := strings.LastIndexByte(p, '\\'); i >= 0 {
			up = p[:i]
		}
		kids[up] = append(kids[up], p)
	}
	var walk func(up string)
	walk = func(up string) {
		list := kids[up]
		slices.Sort(list)
		for _, p := range list {
			f := files[p]
			n++
			ids[p] = n
			m := manifest.Entry{ID: n, Parent: ids[up], Name: p[strings.LastIndexByte(p, '\\')+1:], ModTime: f.mtime}
			switch {
			case up == "":
				m.Kind, m.Label, m.Name, m.ModTime = manifest.Volume, m.Name, "Volume{"+m.Name+"}", 0
			case f.dir:
				m.Kind = manifest.Dir
			case files.linked(p):
				m.Kind, m.Link, m.FileID, m.ModTime = manifest.Hardlink, ids[f.link], "", 0
			default:
				hs, size, err := sess.PutStream(e.ctx, repo.BlobData, strings.NewReader(f.content))
				e.must(err)
				m.Kind, m.Size, m.Chunks = manifest.File, size, hs
			}
			e.must(w.Add(m))
			walk(p)
		}
	}
	walk("")
	e.must(w.Close())
	man, _, err := sess.PutStream(e.ctx, repo.BlobManifest, &buf)
	e.must(err)
	e.must(sess.Flush(e.ctx))
	_, err = e.rs.Commit(e.ctx, man)
	e.must(err)
	return id
}

func (e *tester) index() {
	e.Helper()
	e.must(e.x.Sync(e.ctx, e.rs))
	for {
		id, left, err := e.x.Next(e.ctx)
		e.must(err)
		if left == 0 {
			return
		}
		e.must(e.x.Add(e.ctx, e.rs, id))
	}
}

func split(p string) []string {
	if p == "" {
		return nil
	}
	return strings.Split(p, `\`)
}

// want ist die erwartete Liste eines Ordners als Text.
func want(files tree, dir string) string {
	var out []Entry
	for p, f := range files {
		up := ""
		if i := strings.LastIndexByte(p, '\\'); i >= 0 {
			up = p[:i]
		}
		if up != dir {
			continue
		}
		e := Entry{Name: p[strings.LastIndexByte(p, '\\')+1:], Kind: manifest.File, Size: int64(len(f.content))}
		switch {
		case up == "":
			e.Kind = manifest.Volume
		case f.dir:
			e.Kind = manifest.Dir
		case files.linked(p):
			e.Kind, e.Size = manifest.Hardlink, int64(len(files[f.link].content))
		}
		out = append(out, e)
	}
	SortEntries(out)
	return text(out)
}

func text(list []Entry) string {
	var b strings.Builder
	for _, e := range list {
		fmt.Fprintf(&b, "%s %s %d\n", e.Kind, e.Name, e.Size)
	}
	return b.String()
}

// check vergleicht jeden Ordner jedes Stands mit dem Modell und prüft, dass
// nichts übrig ist, was in keinem Stand steht.
func (e *tester) check(pc backup.ID, model map[backup.ID]tree) {
	e.Helper()
	paths := map[string]bool{}
	for id, files := range model {
		dirs := []string{""}
		for p, f := range files {
			paths[p] = true
			if f.dir {
				dirs = append(dirs, p)
			}
		}
		for _, d := range dirs {
			f, err := e.x.Folder(e.ctx, pc, id, split(d), 0)
			e.must(err)
			if got, w := text(f.Entries), want(files, d); got != w || f.Missing {
				e.Fatalf("Stand %s, Ordner %q:\n%s\nerwartet:\n%s", id, d, got, w)
			}
		}
	}
	var nodes, overlaps int
	e.must(e.x.r.QueryRow(`SELECT COUNT(*) FROM nodes WHERE pc = (SELECT id FROM pcs WHERE pc = ?)`, pc.String()).Scan(&nodes))
	if nodes != len(paths) {
		e.Errorf("%d Pfade im Index, erwartet %d", nodes, len(paths))
	}
	e.must(e.x.r.QueryRow(`SELECT COUNT(*) FROM vers x JOIN vers y ON x.pc = y.pc AND x.node = y.node AND x.a < y.a AND x.b >= y.a`).Scan(&overlaps))
	if overlaps != 0 {
		e.Errorf("%d überlappende Zeiträume", overlaps)
	}
}

// mutate ändert einen Baum zufällig.
func mutate(r *rand.Rand, old tree) tree {
	files := maps.Clone(old)
	dirs := func() []string {
		var out []string
		for p, f := range files {
			if f.dir {
				out = append(out, p)
			}
		}
		slices.Sort(out)
		return out
	}
	for range 1 + r.IntN(6) {
		ds := dirs()
		d := ds[r.IntN(len(ds))]
		p := d + `\` + string(rune('a'+r.IntN(5)))
		switch r.IntN(6) {
		case 0, 1, 2: // Datei neu oder geändert, auch statt eines Ordners
			drop(files, p)
			files[p] = file{content: strings.Repeat("x", 1+r.IntN(3)), mtime: int64(1 + r.IntN(3))}
		case 3:
			if !files[p].dir {
				files[p] = file{dir: true, mtime: 5}
			}
		case 4:
			drop(files, p)
		case 5:
			if to := d + `\a`; to < p && !files[to].dir && files[to].content != "" && files[to].link == "" {
				drop(files, p)
				files[p] = file{link: to}
			}
		}
	}
	return files
}

func drop(files tree, p string) {
	maps.DeleteFunc(files, func(q string, _ file) bool { return q == p || strings.HasPrefix(q, p+`\`) })
}

func TestRandom(t *testing.T) {
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 7))
			e := newTester(t)
			pc, _ := backup.NewID()
			model, deleted := map[backup.ID]tree{}, map[backup.ID]tree{}
			cur := tree{"C:": {dir: true}, "D:": {dir: true}}
			for i := range 25 {
				cur = mutate(r, cur)
				model[e.commit(pc, t0.Add(time.Duration(i)*24*time.Hour), cur)] = cur
				if r.IntN(3) == 0 {
					continue // mehrere Stände auf einmal
				}
				if r.IntN(3) == 0 && len(model) > 2 {
					ids := slices.Collect(maps.Keys(model))
					id := ids[r.IntN(len(ids))]
					e.must(e.rs.DeleteSnapshots(e.ctx, []backup.ID{id}, t0))
					deleted[id] = model[id]
					delete(model, id)
				}
				if r.IntN(4) == 0 {
					for id := range deleted {
						_, err := e.rs.UndeleteSnapshot(e.ctx, id)
						e.must(err)
						model[id] = deleted[id]
						delete(deleted, id)
						break
					}
				}
				e.index()
				e.check(pc, model)
			}
		})
	}
}

func TestVersionsAndSearch(t *testing.T) {
	e := newTester(t)
	pc, _ := backup.NewID()
	other, _ := backup.NewID()
	day := func(n int) time.Time { return t0.AddDate(0, 0, n) }
	base := func(extra tree) tree {
		f := tree{"C:": {dir: true}, `C:\Users`: {dir: true}, `C:\Users\anna`: {dir: true}, `C:\Daten`: {dir: true}}
		maps.Copy(f, extra)
		return f
	}
	mt := func(n int) int64 { return day(n).UnixNano() }
	s0 := e.commit(pc, day(0), base(tree{`C:\Users\anna\Bericht 2025.docx`: {content: "eins", mtime: mt(-9)}, `C:\Daten\Übersicht[1].xlsx`: {content: "u", mtime: mt(-3)}}))
	s1 := e.commit(pc, day(1), base(tree{`C:\Users\anna\Bericht 2025.docx`: {content: "zwei!", mtime: mt(1)}, `C:\Daten\bericht.txt`: {content: "t", mtime: mt(0)}}))
	e.commit(pc, day(2), base(tree{`C:\Users\anna\Bericht 2025.docx`: {content: "zwei!", mtime: mt(2)}})) // nur die Zeit
	e.commit(pc, day(3), base(tree{`C:\Users\anna\Bericht 2025.docx`: {content: "eins", mtime: mt(3)}}))
	e.commit(other, day(3), base(tree{`C:\Daten\Bericht geheim.txt`: {content: "x"}}))
	e.index()

	vs, err := e.x.Versions(e.ctx, pc, split(`C:\Users\anna\Bericht 2025.docx`))
	e.must(err)
	if len(vs) != 3 || !vs[0].Current || vs[1].Size != 5 || !vs[1].First.Equal(day(1)) || !vs[1].Last.Equal(day(2)) || vs[1].Modified.UnixNano() != mt(2) || vs[2].Snapshot != s0 {
		t.Fatalf("Fassungen: %+v", vs)
	}
	f, err := e.x.Folder(e.ctx, pc, s1, split(`c:\users\ANNA\weg`), 0)
	e.must(err)
	if !f.Missing || strings.Join(f.Path, `\`) != `C:\Users\anna` || len(f.Entries) != 1 || f.Entries[0].Versions != 3 || len(f.Tree) != 4 || !f.Tree[1][1].Kids || f.Tree[1][0].Kids {
		t.Fatalf("Ordner: %+v", f)
	}
	if _, err := e.x.Folder(e.ctx, other, s1, nil, 0); !errors.Is(err, ErrNotIndexed) {
		t.Errorf("Stand eines anderen PCs: %v", err)
	}

	find := func(q Query) string {
		t.Helper()
		if q.Limit == 0 {
			q.Limit = 500
		}
		hits, more, err := e.x.Search(e.ctx, pc, q)
		e.must(err)
		var out []string
		for _, h := range hits {
			x := fmt.Sprintf("%s@%d", strings.Join(h.Path, `\`), int(h.Last.Sub(t0).Hours()/24))
			if h.Gone {
				x += " weg"
			}
			out = append(out, x)
		}
		if more {
			out = append(out, "…")
		}
		return strings.Join(out, "; ")
	}
	for _, c := range []struct {
		name string
		q    Query
		want string
	}{
		{"enthält", Query{Text: "BERICHT"}, `C:\Users\anna\Bericht 2025.docx@3; C:\Daten\bericht.txt@1 weg`},
		{"zwei Wörter", Query{Text: "2025 beri"}, `C:\Users\anna\Bericht 2025.docx@3`},
		{"Muster", Query{Text: "*.txt"}, `C:\Daten\bericht.txt@1 weg`},
		{"Muster gilt ganz", Query{Text: "bericht?"}, ``},
		{"Umlaut und Klammer", Query{Text: "übersicht[1]*"}, `C:\Daten\Übersicht[1].xlsx@0 weg`},
		{"im Ordner", Query{Text: "bericht", Folder: split(`C:\Users`)}, `C:\Users\anna\Bericht 2025.docx@3`},
		{"nur gelöschte", Query{Text: "ericht", Deleted: true}, `C:\Daten\bericht.txt@1 weg`},
		{"alles Gelöschte", Query{Text: "*", Deleted: true}, `C:\Daten\bericht.txt@1 weg; C:\Daten\Übersicht[1].xlsx@0 weg`},
		{"gesichert", Query{Text: "bericht", From: day(0), To: day(1)}, `C:\Users\anna\Bericht 2025.docx@0`},
		{"geändert", Query{Text: "bericht", From: day(-10), To: day(1), Changed: true}, `C:\Users\anna\Bericht 2025.docx@0; C:\Daten\bericht.txt@1 weg`},
		{"Grenze", Query{Text: "*", Limit: 1}, `C:\Users\anna@3; …`},
		{"nichts", Query{Text: " "}, ``},
	} {
		if got := find(c.q); got != c.want {
			t.Errorf("%s: %s, erwartet %s", c.name, got, c.want)
		}
	}
}

// Entfernte Pfade und gelöschte Stände hinterlassen keine Namen in der
// Datei, auch nicht im WAL.
func TestNoRemains(t *testing.T) {
	e := newTester(t)
	pc, _ := backup.NewID()
	files := tree{"C:": {dir: true}, `C:\Geheimordner`: {dir: true}, `C:\Geheimordner\geheimdatei.txt`: {content: "g"},
		`C:\Links`: {dir: true}, `C:\Links\geheimlink.txt`: {link: `C:\Geheimordner\geheimdatei.txt`}, `C:\Links\bleibt.txt`: {content: "b"}}
	a := e.commit(pc, t0, files)
	old := maps.Clone(files)
	old[`C:\Links\nuralt.txt`] = file{content: "n"}
	b := e.commit(pc, t0.Add(-time.Hour), old)
	e.index()
	for _, id := range []backup.ID{a, b} {
		if _, err := e.rs.RemovePath(e.ctx, id, `c:\geheimordner`); err != nil {
			t.Fatal(err)
		}
	}
	e.must(e.x.RemovePath(e.ctx, e.rs, pc, `c:\geheimordner`))
	for _, m := range []tree{files, old} {
		drop(m, `C:\Geheimordner`)
		delete(m, `C:\Links\geheimlink.txt`)
	}
	e.check(pc, map[backup.ID]tree{a: files, b: old})
	if _, left, _ := e.x.Next(e.ctx); left != 0 {
		t.Error("liest nach dem Entfernen neu ein")
	}
	e.must(e.x.Sync(e.ctx, e.rs))
	if _, left, _ := e.x.Next(e.ctx); left != 0 {
		t.Error("Revisionen nicht übernommen")
	}
	e.must(e.rs.DeleteSnapshots(e.ctx, []backup.ID{b}, t0))
	e.must(e.x.Sync(e.ctx, e.rs))
	e.check(pc, map[backup.ID]tree{a: files})
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(Path(e.data) + suffix)
		if err != nil {
			t.Fatal(err)
		}
		low := bytes.ToLower(raw)
		for _, s := range []string{"geheim", "nuralt"} {
			if bytes.Contains(low, []byte(s)) {
				t.Errorf("%q noch lesbar in files.db%s", s, suffix)
			}
		}
		if suffix == "" && !bytes.Contains(low, []byte("bleibt.txt")) {
			t.Error("Namen stehen nicht in der Datei; der Test prüft nichts")
		}
	}
	// Ohne RemovePath im Index beginnt der PC von vorn.
	if _, err := e.rs.RemovePath(e.ctx, a, `C:\Links`); err != nil {
		t.Fatal(err)
	}
	e.must(e.x.Sync(e.ctx, e.rs))
	if _, left, _ := e.x.Next(e.ctx); left != 1 {
		t.Error("geänderter Stand bleibt stehen")
	}
	if _, err := e.x.Folder(e.ctx, pc, a, nil, 0); !errors.Is(err, ErrNotIndexed) {
		t.Errorf("zeigt noch: %v", err)
	}
}

func TestReplacedAndShared(t *testing.T) {
	e := newTester(t)
	pc, _ := backup.NewID()
	e.commit(pc, t0, tree{"C:": {dir: true}})
	e.index()
	y, err := Open(e.ctx, e.data, e.rs.Repo.ID())
	e.must(err)
	if y != e.x {
		t.Error("nicht geteilt")
	}
	y.Close()
	if s, err := e.x.Snaps(e.ctx, pc); err != nil || len(s) != 1 || !s[0].Ready {
		t.Fatalf("nach dem Schließen des zweiten: %+v %v", s, err)
	}
	e.x.Close()
	// Beschädigt oder zu einem anderen Repository: beginnt leer.
	other, _ := backup.NewID()
	for _, prepare := range []func(){func() {}, func() { e.must(os.WriteFile(Path(e.data), []byte(strings.Repeat("kaputt ", 999)), 0o600)) }} {
		prepare()
		x, err := Open(e.ctx, e.data, other)
		e.must(err)
		if s, err := x.Snaps(e.ctx, pc); err != nil || len(s) != 0 {
			t.Errorf("nicht leer: %+v %v", s, err)
		}
		x.Close()
	}
	e.x, err = Open(e.ctx, e.data, e.rs.Repo.ID())
	e.must(err)
}
