package backuprepo

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
)

// snapshot legt einen Stand mit einer Datei an, wie ein Sicherungslauf.
func snapshot(t *testing.T, s *repo.Store, pc, id backup.ID, created time.Time, content []byte) {
	t.Helper()
	sess := s.NewSession()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: created})
	must(t, err)
	must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"}))
	hs, size, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(content))
	must(t, err)
	must(t, w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.File, Name: "tag.txt", Size: size, Chunks: hs}))
	must(t, w.Close())
	man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
	must(t, err)
	must(t, sess.Flush(ctx))
	_, err = s.Commit(ctx, man)
	must(t, err)
}

func TestCleanup(t *testing.T) {
	data, _, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	pc := backup.ID{0xaa}
	for i := range 35 {
		content := []byte(fmt.Sprintf("Stand vom Tag %d\n", i))
		snapshot(t, s, pc, backup.ID{byte(i + 1)}, now.AddDate(0, 0, -i), content)
	}
	// Stand 33 (32 Tage alt) bleibt dauerhaft.
	rule := Rules{
		Rule: func(backup.ID) retention.Rule { return retention.Rule{Daily: 30} },
		Keep: func(snap backup.ID) bool { return snap == backup.ID{33} },
	}
	rep, err := Cleanup(ctx, s, rule, now, time.UTC)
	must(t, err)
	if len(rep.Deleted) != 4 || rep.Pending.Snapshots != 4 || rep.Condemned == 0 || rep.DeletedPacks != 0 || slices.Contains(rep.Deleted, backup.ID{33}) {
		t.Fatalf("erster Lauf %+v", rep)
	}
	if snaps, _ := s.Index.Snapshots(ctx, pc); len(snaps) != 31 {
		t.Fatalf("%d Stände bleiben", len(snaps))
	}
	rep, err = Cleanup(ctx, s, rule, now.Add(repo.DefaultGrace+time.Hour), time.UTC)
	must(t, err)
	if len(rep.Deleted) != 0 || len(rep.Purged) != 4 || rep.DeletedPacks == 0 || rep.Pending != (repo.Pending{}) {
		t.Fatalf("nach der Karenz %+v", rep)
	}
	if sum := rep.Summary(); sum == "" {
		t.Fatal("keine Zusammenfassung")
	}
	if _, err := Cleanup(ctx, s, Rules{Rule: func(backup.ID) retention.Rule { return retention.Rule{} }}, now, time.UTC); err == nil {
		t.Fatal("Regel ohne Tagesstände angenommen")
	}
}

// Ein Index der Version 1 (B1) wird beim Öffnen neu aufgebaut.
func TestOpenRebuildsOldIndex(t *testing.T) {
	data, _, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	snapshot(t, s, backup.ID{0xaa}, backup.ID{1}, now, []byte("Inhalt"))
	must(t, s.Index.Close())
	db, err := sql.Open("sqlite", p(data, IndexFile))
	must(t, err)
	_, err = db.Exec("PRAGMA user_version = 1")
	must(t, err)
	must(t, db.Close())

	s, _, rebuilt, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	if rebuilt == nil || rebuilt.Snapshots != 1 {
		t.Fatalf("Neuaufbau %+v", rebuilt)
	}
	if _, err := os.Stat(p(data, IndexFile) + ".neu"); err == nil {
		t.Fatal("Zwischendatei liegengeblieben")
	}
}

func TestCheckAndStatus(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	content := bytes.Repeat([]byte("Wartungsfenster und Neustart. "), 40000)
	snapshot(t, s, backup.ID{0xaa}, backup.ID{1}, now, content)
	rep, err := Check(ctx, s, CheckSample, 0, now)
	must(t, err)
	if rep.Packs != 1 || !rep.OK() {
		t.Fatalf("Stichprobe %+v", rep)
	}
	packs, _ := filepath.Glob(filepath.Join(repoPath, "packs", "*", "*.pack"))
	if len(packs) != 1 {
		t.Fatalf("%d Packs", len(packs))
	}
	b, err := os.ReadFile(packs[0])
	must(t, err)
	b[48+4+38+10] ^= 0x40 // Nutzdaten des ersten Datensatzes
	must(t, os.WriteFile(packs[0], b, 0o600))
	rep, err = Check(ctx, s, CheckAll, 0, now.Add(time.Hour))
	must(t, err)
	if rep.OK() || len(rep.Damaged) != 1 || !strings.Contains(CheckSummary(rep), "1 Stände beschädigt") {
		t.Fatalf("Befund %+v: %s", rep, CheckSummary(rep))
	}
	rep, err = Check(ctx, s, CheckStructure, 0, now.Add(2*time.Hour))
	must(t, err)
	if len(rep.Damaged) != 1 || rep.Snapshots != 1 {
		t.Fatalf("Struktur %+v", rep)
	}
	must(t, s.Index.Close())
	st, err := GetStatus(ctx, data)
	must(t, err)
	if len(st.Damaged) != 1 || !st.LastSample.Equal(now.Add(time.Hour)) || !st.LastStruct.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("Stand %+v", st)
	}

	// Befunde für die Benachrichtigung, mit Namen des PCs.
	s, _, _, err = Open(ctx, data)
	must(t, err)
	must(t, UpdateHealth(ctx, data, s, now))
	must(t, s.Index.Close())
	pc := backup.ID{0xaa}.String()
	ps := problemKeys(Problems(data, now, func(id string) string { return "PC-" + id[:2] }))
	if p, ok := ps["damaged:"+pc]; !ok || p.PC != "PC-aa" || !strings.Contains(p.Text, "(1)") {
		t.Fatalf("Probleme %+v", ps)
	}
}
