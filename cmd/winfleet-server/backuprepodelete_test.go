package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// putSnapshot legt einen Stand mit einer Datei für pc an.
func putSnapshot(t *testing.T, rs *repo.Store, pc backup.ID, content []byte) backup.ID {
	t.Helper()
	ctx := context.Background()
	ss := rs.NewSession()
	fh, _, err := ss.PutStream(ctx, repo.BlobData, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := backup.NewID()
	var buf bytes.Buffer
	mw, _ := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: pc, Created: time.Now().UTC()})
	for _, e := range []manifest.Entry{
		{ID: 1, Kind: manifest.Volume, Name: "11111111-2222-3333-4444-555555555555", Label: "C:"},
		{ID: 2, Parent: 1, Kind: manifest.File, Name: "a.txt", Size: int64(len(content)), Chunks: fh},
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
	return snap
}

// TestRepoDeletePC: Sicherungen löschen geht nur bei gesperrten oder
// gelöschten PCs, nur mit der richtigen Bestätigung, in die Karenz und mit
// Eintrag im Audit-Log (I19).
func TestRepoDeletePC(t *testing.T) {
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
	now := time.Now()
	tok, _, err := st.CreateEnrollmentToken(ctx, cliActor, "", store.DefaultTokenTTL, now)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(string) (*x509.Certificate, error) {
		return &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: now, NotAfter: now.Add(time.Hour)}, nil
	}
	agentID, _, err := st.Enroll(ctx, tok, protocol.EnrollRequest{Hostname: "PC-07", Version: protocol.MinAgentBackup,
		OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}, "10.0.0.7", sign, now)
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := backup.ParseID(agentID)
	gone, _ := backup.NewID() // ein schon gelöschter PC

	_, code, err := backuprepo.Init(data, filepath.Join(t.TempDir(), "repo"), now)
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
	putSnapshot(t, rs, pc, []byte("erster Stand"))
	putSnapshot(t, rs, pc, []byte("zweiter Stand"))
	putSnapshot(t, rs, gone, []byte("Stand eines gelöschten PCs"))
	rs.Index.Close()

	count := func(id backup.ID) (live, deleted int) {
		t.Helper()
		rs, _, _, err := backuprepo.Open(ctx, data)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Index.Close()
		snaps, err := rs.Index.Snapshots(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		dels, err := rs.DeletedSnapshots(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range dels {
			if d.PC == id {
				deleted++
			}
		}
		return len(snaps), deleted
	}
	run := func(args ...string) error {
		return repoDeletePCCmd(append([]string{"-data", data}, args...))
	}

	// Aktiver PC: abgelehnt, auch mit richtigem Namen.
	if err := run(pc.String(), "-confirm", "PC-07"); err == nil || !strings.Contains(err.Error(), "nicht gesperrt") {
		t.Fatalf("aktiver PC: %v", err)
	}
	if err := st.RevokeAgent(ctx, cliActor, agentID, "Test", now); err != nil {
		t.Fatal(err)
	}
	// Falscher Name: nichts gelöscht.
	if err := run(pc.String(), "-confirm", "PC-08"); err == nil {
		t.Fatal("falscher Name angenommen")
	}
	if l, d := count(pc); l != 2 || d != 0 {
		t.Fatalf("nach falschem Namen: %d/%d", l, d)
	}
	// Richtiger Name, ohne Rücksicht auf Groß- und Kleinschreibung.
	out := capture(t, func() error { return run(pc.String(), "-confirm", "pc-07") })
	if !strings.Contains(out, "2 Stände in der Karenz") {
		t.Fatalf("Ausgabe:\n%s", out)
	}
	if l, d := count(pc); l != 0 || d != 2 {
		t.Fatalf("nach dem Löschen: %d/%d", l, d)
	}
	if l, _ := count(gone); l != 1 {
		t.Fatal("Stand eines anderen PCs fehlt")
	}
	// Gelöschter PC: Bestätigung mit der ID, nicht mit einem Namen.
	if err := run(gone.String(), "-confirm", "PC-07"); err == nil {
		t.Fatal("gelöschter PC mit Namen bestätigt")
	}
	capture(t, func() error { return run(gone.String(), "-confirm", gone.String()) })
	if l, d := count(gone); l != 0 || d != 1 {
		t.Fatalf("gelöschter PC: %d/%d", l, d)
	}
	// Nichts mehr da: kein Fehler, kein Eintrag.
	if out := capture(t, func() error { return run(gone.String(), "-confirm", gone.String()) }); !strings.Contains(out, "Keine Stände") {
		t.Fatalf("leer:\n%s", out)
	}

	entries, err := st.AuditFor(ctx, []string{"backup-repo.delete-pc"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("Audit-Log: %+v", entries)
	}
}
