package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/restorejob"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/api"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// restoreSnapshot lädt einen Stand hoch: C:\a\groß.bin (3), C:\a\k.txt (5),
// C:\b\innen.txt (7) als Hardlink auf 5, C:\b\auch.txt (8) ebenso,
// C:\geheim.txt (9).
func (e *backupEnv) restoreSnapshot(c *client.Client, pc backup.ID, big []byte) (snap backup.ID, chunkOf map[uint64][]protocol.BackupChunk) {
	e.t.Helper()
	ctx := context.Background()
	r, err := begin(e.t, c)
	if err != nil {
		e.t.Fatal(err)
	}
	content := map[uint64][]byte{3: big, 5: []byte("kleiner Text"), 9: []byte("nicht angefordert")}
	chunkOf = map[uint64][]protocol.BackupChunk{}
	hashes := func(id uint64) (hs []backup.Hash) {
		for _, c := range chunkOf[id] {
			hs = append(hs, c.Hash)
		}
		return hs
	}
	var all []protocol.BackupChunk
	for id, b := range content {
		chunkOf[id] = chunks(e.t, protocol.BackupChunkData, b)
		all = append(all, chunkOf[id]...)
	}
	snap, _ = backup.NewID()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: pc, Created: time.Now().UTC()})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, en := range []manifest.Entry{
		{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "a"},
		{ID: 3, Parent: 2, Kind: manifest.File, Name: "groß.bin", Size: int64(len(big)), Chunks: hashes(3)},
		{ID: 5, Parent: 2, Kind: manifest.File, Name: "k.txt", Size: int64(len(content[5])), Chunks: hashes(5)},
		{ID: 6, Parent: 1, Kind: manifest.Dir, Name: "b"},
		{ID: 7, Parent: 6, Kind: manifest.Hardlink, Name: "innen.txt", Link: 5},
		{ID: 8, Parent: 6, Kind: manifest.Hardlink, Name: "auch.txt", Link: 5},
		{ID: 9, Parent: 1, Kind: manifest.File, Name: "geheim.txt", Size: int64(len(content[9])), Chunks: hashes(9)},
		{ID: 10, Parent: 1, Kind: manifest.Symlink, Name: "weg", Target: `C:\a`},
	} {
		if err := w.Add(en); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		e.t.Fatal(err)
	}
	mc := chunks(e.t, protocol.BackupChunkManifest, buf.Bytes())
	if _, err := c.BackupPack(ctx, r.RunID, packBytes(e.t, append(all, mc...))); err != nil {
		e.t.Fatal(err)
	}
	if _, err := c.BackupCommit(ctx, r.RunID, protocol.BackupCommitRequest{Manifest: hexes(mc)}); err != nil {
		e.t.Fatal(err)
	}
	return snap, chunkOf
}

// order legt einen Auftrag an und stellt ihn zu.
func (e *backupEnv) order(c *client.Client, snap backup.ID, entry uint64) (string, protocol.BackupRestoreParams) {
	e.t.Helper()
	return e.orderMode(c, snap, entry, protocol.RestoreFolder)
}

func (e *backupEnv) orderMode(c *client.Client, snap backup.ID, entry uint64, mode protocol.RestoreMode) (string, protocol.BackupRestoreParams) {
	e.t.Helper()
	ctx := context.Background()
	p := protocol.BackupRestoreParams{Snapshot: snap.String(), Entry: entry, Mode: mode}
	id, err := e.api.Enqueue(ctx, cli, c.Identity().AgentID, protocol.CmdBackupRestore, p, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	// Vor der Zustellung gibt es nichts zu lesen.
	if err := c.RestoreList(ctx, id, io.Discard); apiErr(err).Code != protocol.ErrCodeRestoreJob {
		e.t.Errorf("Liste vor der Zustellung: %v", err)
	}
	r, err := c.Poll(ctx)
	if err != nil || len(r.Commands) != 1 || r.Commands[0].ID != id {
		e.t.Fatalf("Zustellung: %+v %v", r, err)
	}
	return id, p
}

func restoreRunner(t *testing.T, c *client.Client) *restorejob.Runner {
	return &restorejob.Runner{Source: c, Root: filepath.Join(t.TempDir(), restorejob.FolderName),
		ClaimRoot: func(p string) error { return os.MkdirAll(p, 0o700) },
		Free:      func(string) (uint64, error) { return 1 << 40, nil },
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Wait:      func(context.Context, time.Duration) error { return nil }}
}

// Ganzer Weg über mTLS: sichern, Auftrag, zurückschreiben, Ergebnis. Danach
// ist das Lesen zu.
func TestRestoreRoundTrip(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	big := randomBytes(5<<20, 7)
	snap, _ := e.restoreSnapshot(c, pc, big)

	job, p := e.order(c, snap, 2)
	r := restoreRunner(t, c)
	d, err := r.Run(ctx, job, p)
	if err != nil || d.Files != 2 || d.FailedCount != 0 {
		t.Fatalf("Ordner a: %+v %v", d, err)
	}
	base := filepath.Join(r.Root, snap.String(), "C")
	if b, err := os.ReadFile(filepath.Join(base, "a", "groß.bin")); err != nil || !bytes.Equal(b, big) {
		t.Errorf("groß.bin: %d Byte, %v", len(b), err)
	}
	if _, err := os.Stat(filepath.Join(base, "geheim.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Error("Datei außerhalb des Eintrags geschrieben")
	}
	now := time.Now()
	if err := c.Result(ctx, protocol.Result{CommandID: job, Status: protocol.AckDone, StartedAt: now, FinishedAt: now, Data: d.JSON()}); err != nil {
		t.Fatal(err)
	}
	if err := c.RestoreList(ctx, job, io.Discard); apiErr(err).Code != protocol.ErrCodeRestoreJob {
		t.Errorf("Liste nach dem Ergebnis: %v", err)
	}

	// Hardlinks auf eine Datei außerhalb des Ordners: Der Inhalt kommt mit.
	job, p = e.order(c, snap, 6)
	if d, err = r.Run(ctx, job, p); err != nil || d.Files != 2 {
		t.Fatalf("Ordner b: %+v %v", d, err)
	}
	for _, n := range []string{"innen.txt", "auch.txt"} {
		if b, err := os.ReadFile(filepath.Join(base, "b", n)); err != nil || string(b) != "kleiner Text" {
			t.Errorf("%s: %q %v", n, b, err)
		}
	}
	// Ein Hardlink allein.
	job, p = e.order(c, snap, 7)
	r = restoreRunner(t, c)
	if d, err = r.Run(ctx, job, p); err != nil || d.Files != 1 {
		t.Fatalf("Hardlink: %+v %v", d, err)
	}
}

// Der Agent liest nur, was sein laufender Auftrag nennt.
func TestRestoreReadIsBound(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	a, pcA := e.pcClient(true)
	b, _ := e.pcClient(true)
	snap, chunkOf := e.restoreSnapshot(a, pcA, randomBytes(1<<20, 8))
	in, out := hexes(chunkOf[5])[0], hexes(chunkOf[9])[0]

	job, _ := e.order(a, snap, 2)
	// Ein Chunk geht auch ohne vorherige Liste, etwa nach einem Neustart
	// des Servers.
	if got, err := a.RestoreChunk(ctx, job, in); err != nil || string(got) != "kleiner Text" {
		t.Fatalf("Chunk: %q %v", got, err)
	}
	for name, f := range map[string]func() error{
		"Chunk außerhalb des Eintrags": func() error { _, err := a.RestoreChunk(ctx, job, out); return err },
		"unbekannter Chunk":            func() error { _, err := a.RestoreChunk(ctx, job, backup.Hash{1}.String()); return err },
		"kein Hash":                    func() error { _, err := a.RestoreChunk(ctx, job, "x"); return err },
	} {
		if err := f(); apiErr(err).Code != protocol.ErrCodeRestoreChunk {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, f := range map[string]func() error{
		"Liste eines anderen PCs": func() error { return b.RestoreList(ctx, job, io.Discard) },
		"Chunk eines anderen PCs": func() error { _, err := b.RestoreChunk(ctx, job, in); return err },
		"erfundener Auftrag":      func() error { return a.RestoreList(ctx, protocol.NewID(), io.Discard) },
		"kein Auftrag":            func() error { return a.RestoreList(ctx, "xyz", io.Discard) },
	} {
		if err := f(); apiErr(err).Code != protocol.ErrCodeRestoreJob {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ein Auftrag für b mit dem Stand von a liefert nichts.
	jobB, _ := e.order(b, snap, 2)
	if err := b.RestoreList(ctx, jobB, io.Discard); apiErr(err).Code != protocol.ErrCodeRestoreGone {
		t.Errorf("fremder Stand: %v", err)
	}
	if _, err := b.RestoreChunk(ctx, jobB, in); apiErr(err).Code != protocol.ErrCodeRestoreGone {
		t.Errorf("Chunk aus fremdem Stand: %v", err)
	}
	// Eine Verknüpfung und ein fehlender Eintrag.
	for _, entry := range []uint64{10, 99} {
		j, _ := e.order(a, snap, entry)
		if err := a.RestoreList(ctx, j, io.Discard); apiErr(err).Code != protocol.ErrCodeRestoreGone {
			t.Errorf("Eintrag %d: %v", entry, err)
		}
	}

	// Ein im Webinterface entfernter Pfad (I20) ist sofort auch hier weg.
	if err := e.bk.Write(ctx, func(rs *repo.Store) error {
		_, err := rs.RemovePath(ctx, snap, `C:\a\k.txt`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RestoreChunk(ctx, job, in); apiErr(err).Code != protocol.ErrCodeRestoreChunk {
		t.Errorf("entfernter Pfad: %v", err)
	}

	// Sicherung ausgeschaltet: keine Liste mehr (E21).
	if _, err := e.store.SetSettings(ctx, cli, store.ScopePC, a.Identity().AgentID,
		map[string]json.RawMessage{policy.KeyBackupEnabled: json.RawMessage(`false`)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := a.RestoreList(ctx, job, io.Discard); apiErr(err).Code != protocol.ErrCodeBackupOff {
		t.Errorf("Sicherung aus: %v", err)
	}
	// Gesperrter PC (E8).
	if err := e.api.Revoke(ctx, cli, a.Identity().AgentID, "Test"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RestoreChunk(ctx, job, in); !errors.Is(err, client.ErrRevoked) {
		t.Errorf("gesperrt: %v", err)
	}
}

// Während der Wartung wartet der Restore, danach geht es weiter.
func TestRestoreWaitsForMaintenance(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	snap, _ := e.restoreSnapshot(c, pc, randomBytes(1<<20, 9))
	job, p := e.order(c, snap, 1)
	e.bk.Close(ctx) // gibt die Sperre frei
	unlock, err := backuprepo.Lock(e.data)
	if err != nil {
		t.Fatal(err)
	}
	bk := backuprun.New(e.data, e.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.api.Backup = bk
	t.Cleanup(func() { bk.Close(ctx) })
	r := restoreRunner(t, c)
	r.GiveUp = time.Hour
	var waits []time.Duration
	r.Wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		unlock()
		return nil
	}
	d, err := r.Run(ctx, job, p)
	if err != nil || d.Files != 5 || d.SkippedCount != 1 || len(waits) != 1 || waits[0] < protocol.BackupRetryAfter*time.Second {
		t.Errorf("%+v %v, gewartet %v", d, err, waits)
	}
}

// Neuaufgesetzter PC (B5, S17): Er liest die Stände des alten nur mit
// Zuordnung, gesperrtem altem PC und gültigem Vermerk.
func TestRestoreFromOldPC(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	old, pcOld := e.pcClient(true)
	c, pcNew := e.pcClient(true)
	other, _ := e.pcClient(true)
	snap, chunkOf := e.restoreSnapshot(old, pcOld, randomBytes(1<<20, 10))
	chunk := hexes(chunkOf[5])[0]
	assign := func() error {
		return e.store.SetRestoreSource(ctx, cli, pcNew.String(), pcOld.String(), "PC-ALT", e.clock.now())
	}
	allow := func(c *client.Client, until time.Duration) {
		t.Helper()
		a := protocol.RestoreAllow{SetAt: e.clock.now(), By: `PC\admin`}
		if until > 0 {
			a.Until = a.SetAt.Add(until)
		}
		if err := c.RestoreAllow(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	list := func(c *client.Client, job string) string { return code(c.RestoreList(ctx, job, io.Discard)) }
	load := func(c *client.Client, job string) string {
		_, err := c.RestoreChunk(ctx, job, chunk)
		return code(err)
	}

	if err := assign(); !errors.Is(err, store.ErrSourceActive) {
		t.Fatalf("aktiver alter PC: %v", err)
	}
	if err := e.api.Revoke(ctx, cli, pcOld.String(), "neu aufgesetzt"); err != nil {
		t.Fatal(err)
	}
	job, p := e.order(c, snap, 2)
	allow(c, protocol.RestoreAllowFor)
	if got := list(c, job); got != protocol.ErrCodeRestoreGone {
		t.Errorf("ohne Zuordnung: %q", got)
	}
	allow(c, 0)
	if err := assign(); err != nil {
		t.Fatal(err)
	}
	if got := list(c, job); got != protocol.ErrCodeRestoreNotAllowed {
		t.Errorf("ohne Vermerk: %q", got)
	}
	if got := load(c, job); got != protocol.ErrCodeRestoreNotAllowed {
		t.Errorf("Chunk ohne Vermerk: %q", got)
	}
	allow(c, protocol.RestoreAllowFor)
	d, err := restoreRunner(t, c).Run(ctx, job, p)
	if err != nil || d.Files != 2 {
		t.Fatalf("mit Vermerk: %+v %v", d, err)
	}
	// Die Zuordnung gilt nur für diesen PC.
	jobO, _ := e.order(other, snap, 2)
	allow(other, protocol.RestoreAllowFor)
	if got := list(other, jobO); got != protocol.ErrCodeRestoreGone {
		t.Errorf("anderer PC: %q", got)
	}
	// Der Stand gehört weiter dem alten PC.
	if err := e.bk.Read(ctx, func(rs *repo.Store) error {
		h, err := rs.Repo.ReadSnapshot(snap)
		if err == nil && h.PC != pcOld {
			t.Errorf("Stand gehört jetzt %s", h.PC)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Die Chunks sind jetzt gemerkt; der Vermerk zählt trotzdem jedes Mal.
	if got := load(c, job); got != "" {
		t.Errorf("Chunk: %q", got)
	}
	allow(c, 0)
	if got := load(c, job); got != protocol.ErrCodeRestoreNotAllowed {
		t.Errorf("Chunk nach dem Aufheben des Vermerks: %q", got)
	}
	allow(c, protocol.RestoreAllowFor)
	if err := e.store.ClearRestoreSource(ctx, cli, pcNew.String(), e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if got := load(c, job); got != protocol.ErrCodeRestoreGone {
		t.Errorf("Chunk nach dem Aufheben der Zuordnung: %q", got)
	}

	// Löschen des alten PCs lässt die Zuordnung, Löschen des neuen nimmt sie.
	if err := assign(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DeleteAgent(ctx, cli, pcOld.String(), e.clock.now()); err != nil {
		t.Fatal(err)
	}
	if got := load(c, job); got != "" {
		t.Errorf("alter PC gelöscht: %q", got)
	}
	if err := e.api.Revoke(ctx, cli, pcNew.String(), "Test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.DeleteAgent(ctx, cli, pcNew.String(), e.clock.now()); err != nil {
		t.Fatalf("PC mit Zuordnung löschen: %v", err)
	}
	if _, err := e.store.RestoreSource(ctx, pcNew.String()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Zuordnung blieb: %v", err)
	}
}

// original legt der Server nur an, solange der Vermerk am PC gilt.
func TestRestoreOriginalNeedsAllow(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	snap, _ := e.restoreSnapshot(c, pc, randomBytes(1<<20, 11))
	p := protocol.BackupRestoreParams{Snapshot: snap.String(), Entry: 2, Mode: protocol.RestoreOriginal}
	if _, err := e.api.Enqueue(ctx, cli, pc.String(), protocol.CmdBackupRestore, p, time.Hour); !errors.Is(err, api.ErrRestoreOriginal) {
		t.Fatalf("ohne Vermerk: %v", err)
	}
	now := e.clock.now()
	if err := c.RestoreAllow(ctx, protocol.RestoreAllow{SetAt: now, Until: now.Add(protocol.RestoreAllowFor), By: "admin"}); err != nil {
		t.Fatal(err)
	}
	job, _ := e.orderMode(c, snap, 2, protocol.RestoreOriginal)
	if err := c.RestoreList(ctx, job, io.Discard); err != nil {
		t.Errorf("mit Vermerk: %v", err)
	}
}

func code(err error) string {
	if err == nil {
		return ""
	}
	return apiErr(err).Code
}
