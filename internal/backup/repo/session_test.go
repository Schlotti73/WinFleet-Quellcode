package repo

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Volle Packs werden nebenher abgeschlossen: Nach Flush ist alles gespeichert,
// nichts doppelt, auch wenn die Anfrage dazu längst beendet ist.
func TestSessionClosesPacksInBackground(t *testing.T) {
	s, _, _ := newStore(t, true)
	sess := s.NewSession()
	in := random(40<<20, 7)
	req, cancel := context.WithCancel(ctx)
	hs, _, err := sess.PutStream(req, BlobData, bytes.NewReader(in))
	must(t, err)
	cancel()
	// Dieselben Daten noch einmal, teils aus dem offenen, teils aus dem
	// gerade abgeschlossenen Pack.
	_, _, err = sess.PutStream(ctx, BlobData, bytes.NewReader(in))
	must(t, err)
	must(t, sess.Flush(ctx))
	packs, _, blobs, err := s.Counts(ctx)
	must(t, err)
	if packs != 3 || blobs != len(hs) {
		t.Fatalf("%d Packs mit %d Chunks, erwartet 3 mit %d", packs, blobs, len(hs))
	}
	var got []byte
	for _, h := range hs {
		b, err := s.Load(ctx, h)
		must(t, err)
		got = append(got, b...)
	}
	if !bytes.Equal(got, in) {
		t.Fatal("Inhalt verschieden")
	}
}

// Lässt sich ein Pack nicht ablegen, nimmt die Session nichts mehr an, und
// Flush meldet es: Sonst entstünde ein Stand mit fehlenden Chunks.
func TestSessionPackFails(t *testing.T) {
	s, _, _ := newStore(t, true)
	packs := filepath.Join(s.Repo.Root(), "packs")
	must(t, os.Remove(packs))
	must(t, os.WriteFile(packs, nil, 0o600)) // Ordner lässt sich nicht anlegen
	sess := s.NewSession()
	_, _, err := sess.PutStream(ctx, BlobData, bytes.NewReader(random(18<<20, 3)))
	if err == nil {
		err = sess.Flush(ctx)
	}
	if err == nil {
		t.Fatal("Fehler beim Ablegen nicht gemeldet")
	}
	b := []byte("danach")
	if _, err := sess.Put(ctx, BlobData, backup.Sum(b), b); err == nil {
		t.Error("nach dem Fehler noch etwas angenommen")
	}
	if err := sess.Flush(ctx); err == nil {
		t.Error("Flush meldet den Fehler nur einmal")
	}
	sess.Abort()
	if n, _, _, err := s.Counts(ctx); err != nil || n != 0 {
		t.Errorf("%d Packs im Index: %v", n, err)
	}
	left, err := os.ReadDir(filepath.Join(s.Repo.Root(), "tmp"))
	if err != nil || len(left) != 0 {
		t.Errorf("Reste in tmp: %v %v", left, err)
	}
}
