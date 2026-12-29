package repo

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// upload lädt Daten wie ein Agent hoch: zerlegen, Put für jeden Chunk,
// pending für den PC eintragen. Liefert die Chunk-Liste.
func upload(t *testing.T, s *Store, sess *Session, pc backup.ID, typ BlobType, data []byte, now time.Time) []backup.Hash {
	t.Helper()
	c := chunker.New(bytes.NewReader(data))
	var hs []backup.Hash
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		must(t, err)
		h := backup.Sum(b)
		_, err = sess.Put(ctx, typ, h, b)
		must(t, err)
		hs = append(hs, h)
	}
	must(t, s.Index.AddPending(ctx, pc, hs, now))
	return hs
}

// manifestFor schreibt ein Manifest mit einer Datei.
func manifestFor(t *testing.T, pc, id backup.ID, created time.Time, name string, chunks []backup.Hash, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: created})
	must(t, err)
	must(t, w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "D:"}))
	must(t, w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.File, Name: name, Size: size, Chunks: chunks}))
	must(t, w.Close())
	return buf.Bytes()
}

func TestHaveForOnlyOwnChunks(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, sample())
	data := sample()[0].data
	hs, _, err := s.NewSession().PutStream(ctx, BlobData, bytes.NewReader(data))
	must(t, err)
	// A hat sie in einem Stand, B nicht (I12), obwohl sie gespeichert sind.
	for pc, want := range map[backup.ID]bool{pcA: true, pcB: false} {
		got, err := s.Index.HaveFor(ctx, pc, hs)
		must(t, err)
		for i := range got {
			if got[i] != want {
				t.Fatalf("PC %s Chunk %d: %v", pc, i, got[i])
			}
		}
	}
	// Nach dem Upload im laufenden Lauf hat B sie auch.
	sess := s.NewSession()
	upload(t, s, sess, pcB, BlobData, data, t0)
	must(t, sess.Flush(ctx))
	got, err := s.Index.HaveFor(ctx, pcB, hs)
	must(t, err)
	if !got[0] {
		t.Error("eigener Upload nicht erkannt")
	}
}

func TestCommitAs(t *testing.T) {
	s, _, _ := newStore(t, true)
	run(t, s, pcA, snap1, sample())
	now := t0.Add(time.Hour)
	sess := s.NewSession()
	data := random(3<<20, 9)
	hs := upload(t, s, sess, pcB, BlobData, data, now)
	man := manifestFor(t, pcB, snap2, now, "b.bin", hs, int64(len(data)))
	mh := upload(t, s, sess, pcB, BlobManifest, man, now)
	must(t, sess.Flush(ctx))

	// Ein anderer PC kann den Stand nicht abschließen.
	if _, _, err := s.CommitAs(ctx, pcA, mh, now); !errors.Is(err, ErrNotOwn) {
		t.Errorf("fremdes Manifest: %v", err)
	}
	// Chunks eines anderen PCs, deren Hash B kennt, gelten nicht als eigen:
	// Sonst ließe sich erraten, welche Dateien A hat.
	foreign, _, err := s.NewSession().PutStream(ctx, BlobData, bytes.NewReader(sample()[0].data))
	must(t, err)
	sess2 := s.NewSession()
	man2 := manifestFor(t, pcB, snap3, now, "geraten", foreign, int64(len(sample()[0].data)))
	mh2 := upload(t, s, sess2, pcB, BlobManifest, man2, now)
	must(t, sess2.Flush(ctx))
	if _, _, err := s.CommitAs(ctx, pcB, mh2, now); !errors.Is(err, ErrNotOwn) {
		t.Errorf("geratene Chunks: %v", err)
	}

	// Manifest mit fremdem PC im Kopf.
	sess3 := s.NewSession()
	man3 := manifestFor(t, pcA, snap3, now, "b.bin", hs, int64(len(data)))
	mh3 := upload(t, s, sess3, pcB, BlobManifest, man3, now)
	must(t, sess3.Flush(ctx))
	if _, _, err := s.CommitAs(ctx, pcB, mh3, now); !errors.Is(err, ErrForeignPC) {
		t.Errorf("fremder PC im Kopf: %v", err)
	}
	// In der Zukunft.
	if _, _, err := s.CommitAs(ctx, pcB, mh, t0.Add(-2*time.Hour)); err == nil {
		t.Error("Stand aus der Zukunft angenommen")
	}

	snap, sum, err := s.CommitAs(ctx, pcB, mh, now)
	must(t, err)
	if snap.ID != snap2 || snap.PC != pcB || snap.Files != 1 {
		t.Errorf("Stand: %+v", snap)
	}
	if sum != backup.Hash(sha256.Sum256(man)) {
		t.Error("SHA-256 des Manifests falsch")
	}
	if n, _ := s.Index.PendingCount(ctx, pcB); n != 0 {
		t.Errorf("pending nach dem Abschluss: %d", n)
	}
	// Danach sind es eigene Chunks aus refs.
	got, err := s.Index.HaveFor(ctx, pcB, hs)
	must(t, err)
	if !got[0] {
		t.Error("nach dem Abschluss nicht eigen")
	}
	if _, _, err := s.CommitAs(ctx, pcB, mh, now); err == nil {
		t.Error("Stand zweimal angenommen")
	}
}

// Eine erste Sicherung über mehrere Fenster: Das Aufräumen dazwischen darf
// die schon hochgeladenen Packs nicht löschen, erst nach PendingMaxAge.
func TestPendingSurvivesPrune(t *testing.T) {
	s, _, _ := newStore(t, false)
	sess := s.NewSession()
	data := random(4<<20, 5)
	hs := upload(t, s, sess, pcA, BlobData, data, t0)
	must(t, sess.Flush(ctx))
	before := packCount(t, s)
	for d := 1; d <= 20; d++ {
		prune(t, s, t0.Add(time.Duration(d)*24*time.Hour))
	}
	if packCount(t, s) != before {
		t.Fatal("Packs eines laufenden Laufs gelöscht")
	}
	got, err := s.Index.HaveFor(ctx, pcA, hs)
	must(t, err)
	if !got[0] {
		t.Fatal("Upload nach dem Aufräumen nicht mehr eigen")
	}
	// Nach PendingMaxAge ohne Abschluss: frei, vorgemerkt, nach der Karenz weg.
	late := t0.Add(PendingMaxAge + 24*time.Hour)
	rep := prune(t, s, late)
	if rep.PendingExpired == 0 || rep.Condemned == 0 {
		t.Errorf("nicht freigegeben: %+v", rep)
	}
	prune(t, s, late.Add(DefaultGrace+time.Hour))
	if packCount(t, s) != 0 {
		t.Error("alte Uploads nicht gelöscht")
	}
}
