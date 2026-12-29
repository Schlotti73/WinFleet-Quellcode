package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// capture liefert, was f auf die Standardausgabe schreibt.
func capture(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	ferr := f()
	w.Close()
	os.Stdout = old
	out := <-done
	if ferr != nil {
		t.Fatalf("%v\n%s", ferr, out)
	}
	return string(out)
}

// TestRepoLsAndOwnMarkers: ls zeigt die Einträge eines Stands mit dem
// SHA-256 des Inhalts; syncOwnMarkers trägt die Markierungen von
// Datenordner und Repository ein.
func TestRepoLsAndOwnMarkers(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "ca", "ca.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, code, err := backuprepo.Init(data, filepath.Join(t.TempDir(), "repo"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	rs, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("WinFleet "), 100000)
	ss := rs.NewSession()
	fh, _, err := ss.PutStream(ctx, repo.BlobData, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := backup.NewID()
	snap, _ := backup.NewID()
	var buf bytes.Buffer
	mw, _ := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: pc, Created: time.Now().UTC()})
	for _, e := range []manifest.Entry{
		{ID: 1, Kind: manifest.Volume, Name: "11111111-2222-3333-4444-555555555555", Label: "C:"},
		{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Daten"},
		{ID: 3, Parent: 2, Kind: manifest.File, Name: "brief.txt", Size: int64(len(content)), Chunks: fh},
	} {
		if err := mw.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	mh, _, err := ss.PutStream(ctx, repo.BlobManifest, bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Commit(ctx, mh); err != nil {
		t.Fatal(err)
	}
	rs.Index.Close()

	out := capture(t, func() error { return repoLsCmd([]string{"-data", data, "-sha256", "-path", `C:\Daten`, snap.String()}) })
	sum := sha256.Sum256(content)
	if !strings.Contains(out, hex.EncodeToString(sum[:])) || !strings.Contains(out, `C:\Daten\brief.txt`) {
		t.Fatalf("ls:\n%s", out)
	}

	syncOwnMarkers(ctx, data, st, slog.New(slog.DiscardHandler))
	ms, err := st.BackupMarkers(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	// Unter Windows mit Volume-GUID: Datenordner und Repository; unter
	// Linux keine.
	want := 0
	if runtime.GOOS == "windows" {
		want = 2
	}
	if len(ms) != want {
		t.Fatalf("Markierungen des Servers: %+v", ms)
	}
	if v, _ := st.ServerBackupVolumes(ctx); len(ms) == 2 && len(v) != 1 {
		t.Fatalf("Volumes: %v", v)
	}
}
