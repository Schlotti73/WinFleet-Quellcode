package backuprepo

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

func TestPreviewRules(t *testing.T) {
	data, _, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	pc, id := backup.ID{0xaa}, backup.ID{1}

	sess := s.NewSession()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: now})
	must(t, err)
	file := func(id, parent uint64, name string, n int) {
		hs, size, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(bytes.Repeat([]byte{byte(id)}, n)))
		must(t, err)
		must(t, w.Add(manifest.Entry{ID: id, Parent: parent, Kind: manifest.File, Name: name, Size: size, Chunks: hs}))
	}
	dir := func(id, parent uint64, name string) {
		must(t, w.Add(manifest.Entry{ID: id, Parent: parent, Kind: manifest.Dir, Name: name}))
	}
	must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{c}", Label: "C:"}))
	dir(2, 1, "Users")
	dir(3, 2, "anna")
	dir(4, 3, "Downloads")
	file(5, 4, "setup.ISO", 1000)
	dir(6, 4, "sub")
	file(7, 6, "a.txt", 5)
	dir(8, 2, "Public") // kein Profil
	dir(9, 8, "Downloads")
	file(10, 9, "p.iso", 300)
	dir(11, 1, "Daten")
	file(12, 11, "film.iso", 2000)
	must(t, w.Add(manifest.Entry{ID: 13, Parent: 11, Kind: manifest.Hardlink, Name: "link.iso", Link: 12}))
	file(14, 11, "notes.txt", 1)
	must(t, w.Add(manifest.Entry{ID: 15, Kind: manifest.Volume, Name: "Volume{d}", Label: "D:"}))
	dir(16, 15, "Spiele")
	file(17, 16, "game.bin", 500)
	must(t, w.Close())
	man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
	must(t, err)
	must(t, sess.Flush(ctx))
	_, err = s.Commit(ctx, man)
	must(t, err)

	rules := []string{`{Profil}\Downloads`, `*.iso`, `D:\Spiele`, `\Temp`}
	p, err := PreviewRules(ctx, s, pc, id, rules, 3)
	must(t, err)
	want := []RuleCount{{2, 1005}, {3, 2300}, {1, 500}, {0, 0}}
	for i, c := range want {
		if p.Rules[i] != c {
			t.Errorf("%s: %+v, erwartet %+v", rules[i], p.Rules[i], c)
		}
	}
	var got []string
	for _, h := range p.Top {
		got = append(got, h.Path)
	}
	if strings.Join(got, "|") != `C:\Daten\film.iso|C:\Users\anna\Downloads|D:\Spiele` || !p.Top[1].Dir || p.Top[1].Files != 2 || p.Top[0].Rule != 1 {
		t.Fatalf("größte Treffer: %+v", p.Top)
	}
	// Ein ganzes Laufwerk zählt wie im Lauf, andere Laufwerke nicht.
	p, err = PreviewRules(ctx, s, pc, id, []string{`D:\`, `E:\`}, 3)
	must(t, err)
	if p.Rules[0] != (RuleCount{1, 500}) || p.Rules[1] != (RuleCount{}) || len(p.Top) != 1 || p.Top[0].Path != `D:\` || !p.Top[0].Dir || p.Top[0].Bytes != 500 {
		t.Fatalf("ganzes Laufwerk: %+v", p)
	}
	if _, err := PreviewRules(ctx, s, backup.ID{0xbb}, id, rules, 3); err == nil {
		t.Fatal("Stand eines anderen PCs gelesen")
	}
}
