package backuprepo

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
)

// otherVolume lässt im Test alles außerhalb des Repositorys als eigenes
// Volume gelten.
func otherVolume(t *testing.T, repoPath string) {
	old := volumeOf
	t.Cleanup(func() { volumeOf = old })
	volumeOf = func(path string) (string, error) {
		if inside(repoPath, path) {
			return "repo", nil
		}
		return "kopie", nil
	}
}

// openCopy liest eine Kopie wie winfleet-restore: Schlüssel, neuer Index.
func openCopy(t *testing.T, data, path string) (*repo.Store, repo.RebuildReport, repo.CheckReport) {
	t.Helper()
	key, err := loadKey(data)
	must(t, err)
	r, err := repo.Open(path, &key)
	must(t, err)
	x, err := repo.OpenIndex(ctx, filepath.Join(t.TempDir(), "kopie.db"), r.ID())
	must(t, err)
	t.Cleanup(func() { x.Close() })
	s := repo.NewStore(r, x)
	rb, err := s.Rebuild(ctx)
	must(t, err)
	chk, err := s.CheckAll(ctx, now)
	must(t, err)
	return s, rb, chk
}

func twoSnapshots(t *testing.T, data string) {
	t.Helper()
	s, _, _, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	snapshot(t, s, backup.ID{0xaa}, backup.ID{1}, now.AddDate(0, 0, -1), []byte("gestern"))
	snapshot(t, s, backup.ID{0xaa}, backup.ID{2}, now, []byte("heute"))
}

func TestCopyMirror(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	twoSnapshots(t, data)
	target := filepath.Join(t.TempDir(), "kopie")

	// Gleiches Volume wie das Repository: abgelehnt.
	if _, err := Copy(ctx, data, target, CopyOptions{Now: now}); err == nil {
		t.Fatal("Kopie auf dem Volume des Repositorys angenommen")
	}
	otherVolume(t, repoPath)
	if _, err := Copy(ctx, data, filepath.Join(repoPath, "x"), CopyOptions{Now: now}); err == nil {
		t.Fatal("Kopie im Repository angenommen")
	}

	rep, err := Copy(ctx, data, target, CopyOptions{Now: now})
	must(t, err)
	if rep.Copied < 6 || rep.Packs != 2 || rep.Deleted != 0 {
		t.Fatalf("erster Lauf %+v", rep)
	}
	if !MarkerOK(target, MarkerCopy) {
		t.Fatal("Markierung der Kopie fehlt")
	}
	_, rb, chk := openCopy(t, data, target)
	if rb.Snapshots != 2 || rb.Packs != 2 || !chk.OK() {
		t.Fatalf("Kopie nicht lesbar: %+v %+v", rb, chk)
	}
	c, _ := LoadConfig(data)
	if len(c.Copies) != 1 || c.Copies[0].Packs != 2 || !c.Copies[0].Last.Equal(now) {
		t.Fatalf("Kopie nicht vermerkt: %+v", c.Copies)
	}

	rep, err = Copy(ctx, data, target, CopyOptions{Now: now.Add(time.Hour)})
	must(t, err)
	if rep.Copied != 0 || rep.Unchanged < 6 {
		t.Fatalf("zweiter Lauf %+v", rep)
	}

	// Ein fremder Ordner wird nicht zur Kopie.
	foreign := filepath.Join(t.TempDir(), "fremd")
	must(t, os.MkdirAll(foreign, 0o700))
	must(t, os.WriteFile(filepath.Join(foreign, "brief.txt"), []byte("x"), 0o600))
	if _, err := Copy(ctx, data, foreign, CopyOptions{Now: now}); err == nil {
		t.Fatal("voller fremder Ordner angenommen")
	}
}

// Was auf F: gelöscht ist, bleibt 30 Tage auf der Kopie; die Bremse hält
// mehr als 20 % der Packs zurück.
func TestCopyDelayAndBrake(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	otherVolume(t, repoPath)
	twoSnapshots(t, data)
	target := filepath.Join(t.TempDir(), "kopie")
	_, err := Copy(ctx, data, target, CopyOptions{Now: now})
	must(t, err)

	// Stand 1 nach der Regel löschen, nach der Karenz ist sein Pack weg.
	s, _, _, err := Open(ctx, data)
	must(t, err)
	rule := Rules{Rule: func(backup.ID) retention.Rule { return retention.Rule{Daily: 1} }}
	_, err = Cleanup(ctx, s, rule, now, time.UTC)
	must(t, err)
	after := now.Add(repo.DefaultGrace + time.Hour)
	cr, err := Cleanup(ctx, s, rule, after, time.UTC)
	must(t, err)
	must(t, s.Index.Close())
	if cr.DeletedPacks != 1 {
		t.Fatalf("Aufräumen %+v", cr)
	}

	rep, err := Copy(ctx, data, target, CopyOptions{Now: after})
	must(t, err)
	if rep.Deleted != 0 || rep.Waiting != 2 || rep.Packs != 2 {
		t.Fatalf("in der Verzögerung %+v", rep)
	}
	// Stand 1 ist auf der Kopie noch lesbar.
	if _, rb, _ := openCopy(t, data, target); rb.Snapshots != 2 {
		t.Fatalf("Kopie: %d Stände", rb.Snapshots)
	}

	// Nach 30 Tagen: 1 von 2 Packs wäre mehr als 20 %.
	late := after.Add(DefaultCopyDelay)
	rep, err = Copy(ctx, data, target, CopyOptions{Now: late})
	if !errors.Is(err, ErrMassDelete) || rep.Deleted != 0 || rep.Blocked != 1 {
		t.Fatalf("Bremse: %v, %+v", err, rep)
	}
	if _, err := Copy(ctx, data, target, CopyOptions{Now: late, ConfirmDelete: 2}); !errors.Is(err, ErrMassDelete) {
		t.Fatal("falsche Zahl bestätigt")
	}
	rep, err = Copy(ctx, data, target, CopyOptions{Now: late, ConfirmDelete: 1})
	must(t, err)
	if rep.Deleted != 2 || rep.DeletedPacks != 1 || rep.Packs != 1 {
		t.Fatalf("bestätigt %+v", rep)
	}
	if _, rb, chk := openCopy(t, data, target); rb.Snapshots != 1 || !chk.OK() {
		t.Fatalf("Kopie danach: %+v %+v", rb, chk)
	}
}

func TestCopyPurgeNow(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	otherVolume(t, repoPath)
	twoSnapshots(t, data)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	// Fünf Stände mit je einem Pack: Einen zu löschen sind genau 20 %, das
	// lässt die Bremse durch.
	for i := 3; i <= 5; i++ {
		snapshot(t, s, backup.ID{0xbb}, backup.ID{byte(i)}, now, []byte{byte(i), 'x'})
	}
	target := filepath.Join(t.TempDir(), "kopie")
	_, err = Copy(ctx, data, target, CopyOptions{Now: now})
	must(t, err)
	must(t, s.DeleteSnapshots(ctx, []backup.ID{{1}}, now))
	after := now.Add(repo.DefaultGrace + time.Hour)
	_, err = s.Prune(ctx, repo.PruneOptions{Now: now})
	must(t, err)
	_, err = s.Prune(ctx, repo.PruneOptions{Now: after})
	must(t, err)
	must(t, s.Index.Close())

	rep, err := Copy(ctx, data, target, CopyOptions{Now: after, PurgeNow: true})
	must(t, err)
	if rep.DeletedPacks != 1 || rep.Waiting != 0 || rep.Packs != 4 {
		t.Fatalf("sofort gelöscht %+v", rep)
	}
}

func TestMove(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	twoSnapshots(t, data)
	target := filepath.Join(t.TempDir(), "neu")
	if _, err := Move(ctx, data, filepath.Join(data, "x")); err == nil {
		t.Fatal("Umzug in den Datenordner angenommen")
	}
	rep, err := Move(ctx, data, target)
	must(t, err)
	if rep.Repointed || rep.Copied < 6 {
		t.Fatalf("Umzug %+v", rep)
	}
	c, _ := LoadConfig(data)
	if c.Path != target || !MarkerOK(target, MarkerRepo) {
		t.Fatalf("Pfad %s", c.Path)
	}
	if _, err := os.Stat(repoPath); err != nil {
		t.Fatal("alter Ordner entfernt")
	}
	s, _, rebuilt, err := Open(ctx, data)
	must(t, err)
	chk, err := s.CheckAll(ctx, now)
	must(t, err)
	if rebuilt != nil || !chk.OK() || chk.Packs != 2 {
		t.Fatalf("nach dem Umzug: %+v %+v", rebuilt, chk)
	}
	must(t, s.Index.Close())

	// Zurück: Im alten Ordner liegt dasselbe Repository, nur umstellen und
	// den Index neu aufbauen.
	rep, err = Move(ctx, data, repoPath)
	must(t, err)
	if !rep.Repointed || rep.Copied != 0 {
		t.Fatalf("Umstellen %+v", rep)
	}
	s, _, rebuilt, err = Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	if rebuilt == nil || rebuilt.Snapshots != 2 {
		t.Fatalf("Neuaufbau %+v", rebuilt)
	}
}
