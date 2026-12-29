package backuprepo

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

func TestAnalyze(t *testing.T) {
	data, _, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	random := func(n int, seed byte) []byte {
		b := make([]byte, n)
		rand.NewChaCha8([32]byte{seed}).Read(b)
		return b
	}
	// snapshot legt einen Stand an: C:\Users\<nutzer>\AppData\Local\App,
	// C:\ProgramData\Firma und C:\Daten.
	snapshot := func(id, pc backup.ID, user string, files map[string][]byte) {
		t.Helper()
		sess := s.NewSession()
		var buf bytes.Buffer
		w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: now})
		must(t, err)
		must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{c}", Label: "C:"}))
		for i, d := range []struct {
			parent uint64
			name   string
		}{{1, "Users"}, {2, user}, {3, "AppData"}, {4, "Local"}, {5, "App"}, {1, "ProgramData"}, {7, "Firma"}, {1, "Daten"}} {
			must(t, w.Add(manifest.Entry{ID: uint64(i + 2), Parent: d.parent, Kind: manifest.Dir, Name: d.name}))
		}
		next := uint64(10)
		for _, f := range []struct {
			parent uint64
			name   string
		}{{6, "app.dll"}, {8, "gleich.bin"}, {8, "kopie.BIN"}, {8, "stand.db"}, {8, "log.txt"}, {9, "eigen.dat"}, {9, "leer"}} {
			hs, n, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(files[f.name]))
			must(t, err)
			must(t, w.Add(manifest.Entry{ID: next, Parent: f.parent, Kind: manifest.File, Name: f.name, Size: n, Chunks: hs}))
			next++
		}
		must(t, w.Close())
		man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
		must(t, err)
		must(t, sess.Flush(ctx))
		_, err = s.Commit(ctx, man)
		must(t, err)
	}
	pcA, pcB := backup.ID{0xa}, backup.ID{0xb}
	same := random(1<<20, 1)
	app := random(300<<10, 2)
	snapshot(backup.ID{1}, pcA, "anna", map[string][]byte{"app.dll": app, "gleich.bin": same, "kopie.BIN": same,
		"stand.db": random(200<<10, 3), "log.txt": random(1000, 4), "eigen.dat": random(2<<20, 5)})
	snapshot(backup.ID{2}, pcB, "bernd", map[string][]byte{"app.dll": app, "gleich.bin": same, "kopie.BIN": same,
		"stand.db": random(200<<10, 6), "log.txt": random(2000, 7), "eigen.dat": random(1<<20, 8)})

	a, err := Analyze(ctx, s, pcA)
	must(t, err)
	if a.Total.Files != 7 || a.Total.Size != 2*1<<20+300<<10+200<<10+1000+2<<20 {
		t.Errorf("Summe %+v", a.Total)
	}
	// kopie.BIN hat dieselben Chunks wie gleich.bin und zählt nicht noch einmal.
	if a.Total.Shared.Raw != 1<<20+300<<10 || a.Total.Own.Raw != 200<<10+1000+2<<20 {
		t.Errorf("gemeinsam %d, eigen %d", a.Total.Shared.Raw, a.Total.Own.Raw)
	}
	if a.Small.Files != 2 || a.Small.Size != 1000 {
		t.Errorf("kleine Dateien %+v", a.Small)
	}
	group := func(gs []Group, name string) Group {
		for _, g := range gs {
			if g.Name == name {
				return g
			}
		}
		t.Errorf("Gruppe %q fehlt in %+v", name, gs)
		return Group{}
	}
	if g := group(a.Folders, `C:\Users\*\AppData\Local`); g.Files != 1 || g.Shared.Raw != 300<<10 || g.Own.Raw != 0 {
		t.Errorf("AppData: %+v", g)
	}
	if g := group(a.Folders, `C:\ProgramData\Firma`); g.Files != 4 || g.Shared.Raw != 1<<20 || g.Own.Raw != 200<<10+1000 {
		t.Errorf("ProgramData: %+v", g)
	}
	if g := group(a.Types, ".bin"); g.Files != 2 || g.Size != 2<<20 {
		t.Errorf(".bin: %+v", g)
	}
	if g := group(a.Types, "(ohne)"); g.Files != 1 {
		t.Errorf("ohne Endung: %+v", g)
	}
	if m := MostShared(a.Folders); len(m) != 2 || m[0].Name != `C:\ProgramData\Firma` || m[1].Name != `C:\Users\*\AppData\Local` {
		t.Errorf("am meisten gemeinsam: %+v", m)
	}

	b, err := Analyze(ctx, s, pcB)
	must(t, err)
	// app.dll liegt bei verschiedenen Nutzern, also unter anderem Pfad; leere
	// Dateien zählen nicht.
	want := PathMatch{Same: Count{2, 2 << 20}, SameSize: Count{1, 200 << 10}, Different: Count{2, 2<<20 + 1000}}
	if m := ComparePaths(a, b); m != want {
		t.Errorf("Vergleich %+v, erwartet %+v", m, want)
	}

	// Es zählt der letzte Stand, und wer keinen hat, bekommt ErrNotFound.
	if _, err := Analyze(ctx, s, backup.ID{0xc}); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("PC ohne Stand: %v", err)
	}
}

func TestFolderGroup(t *testing.T) {
	for in, want := range map[string]string{
		`C:`:                                   `C:\`,
		`C:\Users`:                             `C:\Users`,
		`C:\Users\anna`:                        `C:\Users\*`,
		`C:\users\anna\Documents\Privat`:       `C:\users\*\Documents`,
		`C:\Users\anna\AppData\Local\Firma\X`:  `C:\Users\*\AppData\Local`,
		`C:\ProgramData\Microsoft\Search\Data`: `C:\ProgramData\Microsoft`,
		`C:\Program Files\7-Zip\Lang`:          `C:\Program Files\7-Zip`,
		`D:\Daten\2026\Kunden`:                 `D:\Daten`,
	} {
		if got := folderGroup(in); got != want {
			t.Errorf("%s: %s, erwartet %s", in, got, want)
		}
	}
	for in, want := range map[string]string{"a.TXT": ".txt", "a": "(ohne)", "a.": "(ohne)", "bericht.vom letzten Dienstag": "(ohne)"} {
		if got := typeGroup(in); got != want {
			t.Errorf("%s: %s, erwartet %s", in, got, want)
		}
	}
}
