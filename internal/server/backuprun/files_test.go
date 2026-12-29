package backuprun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
)

func commitFiles(t *testing.T, rs *repo.Store, pc backup.ID, at time.Time, names ...string) backup.ID {
	t.Helper()
	ctx := context.Background()
	id, _ := backup.NewID()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: at})
	if err != nil {
		t.Fatal(err)
	}
	sess := rs.NewSession()
	w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"})
	w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Daten", ModTime: at.UnixNano()})
	w.Add(manifest.Entry{ID: 3, Parent: 2, Kind: manifest.Dir, Name: "Alt", ModTime: at.UnixNano()})
	for i, n := range names {
		hs, size, err := sess.PutStream(ctx, repo.BlobData, strings.NewReader(n))
		if err != nil {
			t.Fatal(err)
		}
		w.Add(manifest.Entry{ID: uint64(4 + i), Parent: 2, Kind: manifest.File, Name: n, Size: size, ModTime: at.UnixNano(), Chunks: hs})
	}
	w.Add(manifest.Entry{ID: 90, Parent: 1, Kind: manifest.Junction, Name: "Verweis", Target: `C:\Daten`})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Commit(ctx, man); err != nil {
		t.Fatal(err)
	}
	return id
}

// Der Index entsteht im Hintergrund, Stand für Stand, wartet auf Wartung und
// Sicherungen und liefert dasselbe wie das Manifest.
func TestIndexFiles(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, code, err := backuprepo.Init(data, filepath.Join(base, "repo"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	s := New(data, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Now = func() time.Time { return now }
	t.Cleanup(func() { s.Close(ctx) })
	pc, _ := backup.NewID()
	var snaps []backup.ID
	if err := s.Write(ctx, func(rs *repo.Store) error {
		snaps = append(snaps, commitFiles(t, rs, pc, now.Add(-48*time.Hour), "a.txt", "geheim.txt"),
			commitFiles(t, rs, pc, now.Add(-24*time.Hour), "a.txt", "b.txt", "geheim.txt"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var st filesState
	step := func(want time.Duration) {
		t.Helper()
		if wait, err := s.filesStep(ctx, &st); err != nil || wait != want {
			t.Fatalf("Pause %v, erwartet %v: %v", wait, want, err)
		}
	}
	step(filesPause) // Wartung ist noch nie gelaufen, also fällig
	ok := backuprepo.TaskState{Attempt: now, Success: now}
	if err := backuprepo.SaveState(data, map[string]backuprepo.TaskState{backuprepo.TaskCleanup: ok, backuprepo.TaskSample: ok, backuprepo.TaskStructure: ok}); err != nil {
		t.Fatal(err)
	}
	s.runs["x"] = &run{ended: true}
	step(filesPause)
	now = now.Add(filesPatience)
	step(100 * time.Millisecond) // lange genug gewartet
	delete(s.runs, "x")
	step(filesIdle)

	x, err := s.Files(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	for _, path := range []string{"", "C:", `C:\Daten`, `C:\Daten\Alt`, `C:\Daten\weg\ganz`} {
		parts, _ := backuprepo.PathParts(path)
		a, err := x.Folder(ctx, pc, snaps[1], parts, 0)
		if err != nil {
			t.Fatal(err)
		}
		var b fileindex.Folder
		if err := s.Read(ctx, func(rs *repo.Store) error {
			var err error
			b, err = backuprepo.ReadFolder(ctx, rs, pc, snaps[1], parts, 0)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for i := range a.Entries {
			a.Entries[i].Versions = 0
		}
		if len(a.Path) == 0 {
			a.Path, b.Path = nil, nil
		}
		if len(a.Entries) == 0 {
			a.Entries, b.Entries = nil, nil
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%q:\nIndex    %+v\nManifest %+v", path, a, b)
		}
	}
	if err := s.Read(ctx, func(rs *repo.Store) error {
		_, its, err := backuprepo.Locate(ctx, rs, pc, snaps[1], [][]string{{"C:", "Daten", "geheim.txt"}, {"C:"}, {"C:", "Daten"}})
		if err != nil || its[0].ID != 6 || its[1].ID != 1 || its[2].ID != 2 || its[0].Path != `C:\Daten\geheim.txt` {
			t.Errorf("Locate: %+v %v", its, err)
		}
		if _, _, err := backuprepo.Locate(ctx, rs, pc, snaps[1], [][]string{{"C:", "daten"}, {"C:"}}); !errors.Is(err, backuprepo.ErrNoEntry) {
			t.Errorf("falsche Schreibweise: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Entfernter Pfad und gelöschter Stand verschwinden mit der Änderung,
	// ohne dass der Hintergrundlauf dran war.
	if err := s.Write(ctx, func(rs *repo.Store) error {
		if _, err := backuprepo.RemovePath(ctx, rs, pc, `C:\Daten\geheim.txt`); err != nil {
			return err
		}
		if err := backuprepo.ForgetPath(ctx, data, rs, pc, `C:\Daten\geheim.txt`); err != nil {
			return err
		}
		if err := rs.DeleteSnapshots(ctx, snaps[:1], now); err != nil {
			return err
		}
		return backuprepo.UpdateHealth(ctx, data, rs, now)
	}); err != nil {
		t.Fatal(err)
	}
	if hits, _, err := x.Search(ctx, pc, fileindex.Query{Text: "geheim", Limit: 9}); err != nil || len(hits) != 0 {
		t.Errorf("noch zu finden: %+v %v", hits, err)
	}
	if list, err := x.Snaps(ctx, pc); err != nil || len(list) != 1 || list[0].ID != snaps[1] || !list[0].Ready {
		t.Errorf("Stände: %+v %v", list, err)
	}
	if len(s.filesWake) != 1 {
		t.Error("Änderung weckt das Einlesen nicht")
	}
}
