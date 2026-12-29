package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

var now = time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)

// setup legt ein Repository mit einem Stand an: C:\Users\anna mit zwei
// Dateien, einem Hardlink, einer Verknüpfung und dem Namen aux.txt.
func setup(t *testing.T) (root, code string, snap backup.ID) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(base, "repo")
	_, code, err := backuprepo.Init(data, root, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	s, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Index.Close()
	snap = backup.ID{0x51}
	sess := s.NewSession()
	put := func(b []byte) []backup.Hash {
		hs, _, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		return hs
	}
	big := bytes.Repeat([]byte("Bericht "), 300000)
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: backup.ID{0xaa}, Created: now})
	if err != nil {
		t.Fatal(err)
	}
	mt := now.Add(-time.Hour).UnixNano()
	for _, e := range []manifest.Entry{
		{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Users"},
		{ID: 3, Parent: 2, Kind: manifest.Dir, Name: "anna", ModTime: mt},
		{ID: 4, Parent: 3, Kind: manifest.File, Name: "bericht.docx", Size: int64(len(big)), ModTime: mt, Chunks: put(big)},
		{ID: 5, Parent: 3, Kind: manifest.File, Name: "aux.txt", Size: 5, Chunks: put([]byte("hallo"))},
		{ID: 6, Parent: 3, Kind: manifest.Hardlink, Name: "zweitname.docx", Link: 4},
		{ID: 7, Parent: 3, Kind: manifest.Symlink, Name: "link", Target: `C:\Windows`},
	} {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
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
	if _, err := s.Commit(ctx, man); err != nil {
		t.Fatal(err)
	}
	return root, code, snap
}

// tree hält Pfade aller Einträge und Größe und SHA-256 aller Dateien fest.
func tree(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		b.WriteString(p)
		if !d.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %d %x", len(data), sha256.Sum256(data))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestRestore(t *testing.T) {
	root, code, snap := setup(t)
	before := tree(t, root)
	call := func(input string, args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(args, strings.NewReader(input), &out, &errOut)
		return out.String() + errOut.String(), err
	}
	if _, err := call("ABCD-EFGH\n", "list", "-repo", root); err == nil {
		t.Fatal("falscher Code angenommen")
	}
	out, err := call(code+"\n", "list", "-repo", root)
	if err != nil || !strings.Contains(out, snap.String()) || !strings.Contains(out, "PC "+backup.ID{0xaa}.String()) {
		t.Fatalf("list: %v\n%s", err, out)
	}
	out, err = call(code+"\n", "ls", "-repo", root, snap.String(), `c:\users\ANNA`)
	if err != nil || !strings.Contains(out, `C:\Users\anna`) || !strings.Contains(out, "bericht.docx") || !strings.Contains(out, "2400000") {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	if _, err := call(code+"\n", "ls", "-repo", root, snap.String(), `C:\Users\bert`); err == nil {
		t.Fatal("unbekannter Pfad")
	}

	// Mit festgehaltenem Index: zweiter Aufruf ohne Neuaufbau.
	index := filepath.Join(t.TempDir(), "index.db")
	to := filepath.Join(t.TempDir(), "ziel")
	out, err = call(code+"\n", "restore", "-repo", root, "-index", index, "-to", to, snap.String(), `C:\Users`)
	if err != nil || !strings.Contains(out, "1 Ordner, 3 Dateien, 2.4 MB") || !strings.Contains(out, "umbenannt: ") || !strings.Contains(out, "nicht angelegt: ") {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(to, "anna", "bericht.docx"))
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte("Bericht "), 300000)) {
		t.Fatalf("Inhalt: %d Byte, %v", len(got), err)
	}
	if b, err := os.ReadFile(filepath.Join(to, "anna", "zweitname.docx")); err != nil || len(b) != 2400000 {
		t.Fatalf("Hardlink: %d %v", len(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(to, "anna", "_aux.txt")); err != nil || string(b) != "hallo" {
		t.Fatalf("aux.txt: %q %v", b, err)
	}
	if info, err := os.Stat(filepath.Join(to, "anna", "bericht.docx")); err != nil || !info.ModTime().Equal(now.Add(-time.Hour)) {
		t.Fatalf("Zeit: %v %v", info.ModTime(), err)
	}
	if _, err := os.Lstat(filepath.Join(to, "anna", "link")); err == nil {
		t.Fatal("Verknüpfung angelegt")
	}
	// Nichts überschreiben.
	if out, err := call(code+"\n", "restore", "-repo", root, "-index", index, "-to", to, snap.String()); err == nil || !strings.Contains(err.Error(), "nicht leer") {
		t.Fatalf("Ziel nicht leer: %v\n%s", err, out)
	}
	// Ganzer Stand mit dem Volume als Ordner C.
	all := filepath.Join(t.TempDir(), "alles")
	out, err = call(code+"\n", "restore", "-repo", root, "-index", index, "-to", all, snap.String())
	if err != nil || strings.Contains(out, "Index wird aufgebaut") {
		t.Fatalf("ganzer Stand: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(all, "C", "Users", "anna", "aux.txt")); err == nil {
		t.Fatal("aux.txt nicht umbenannt")
	}
	if _, err := os.Stat(filepath.Join(all, "C", "Users", "anna", "_aux.txt")); err != nil {
		t.Fatal(err)
	}
	if after := tree(t, root); after != before {
		t.Fatalf("Repository verändert:\n%s\n---\n%s", before, after)
	}
}
