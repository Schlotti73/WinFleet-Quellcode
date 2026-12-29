package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// backupEnv ist eine Testumgebung mit eingerichtetem Repository.
type backupEnv struct {
	*env
	bk   *backuprun.Service
	data string
	free float64 // Anteil frei für DiskSpace
}

func newBackupEnv(t *testing.T) *backupEnv {
	t.Helper()
	e := newEnv(t)
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	_, code, err := backuprepo.Init(data, filepath.Join(base, "repo"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	be := &backupEnv{env: e, data: data, free: 0.5}
	be.bk = backuprun.New(data, e.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	be.bk.DiskSpace = func(string) (uint64, uint64, error) { return uint64(be.free * 1000), 1000, nil }
	be.bk.Now = e.clock.now
	e.api.Backup = be.bk
	t.Cleanup(func() { be.bk.Close(context.Background()) })
	return be
}

// pcClient tritt bei, meldet Agent 0.10.0 und schaltet die Sicherung ein.
func (e *backupEnv) pcClient(enable bool) (*client.Client, backup.ID) {
	e.t.Helper()
	id := e.enroll()
	c, err := client.New(id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(c.Close)
	if _, err := c.Heartbeat(context.Background(), protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: protocol.MinAgentBackup}); err != nil {
		e.t.Fatal(err)
	}
	if enable {
		if _, err := e.store.SetSettings(context.Background(), cli, store.ScopePC, id.AgentID,
			map[string]json.RawMessage{policy.KeyBackupEnabled: json.RawMessage(`true`)}, time.Now()); err != nil {
			e.t.Fatal(err)
		}
	}
	pc, err := backup.ParseID(id.AgentID)
	if err != nil {
		e.t.Fatal(err)
	}
	return c, pc
}

func begin(t *testing.T, c *client.Client) (protocol.BackupBeginResponse, error) {
	t.Helper()
	p, err := c.BackupPolicy(context.Background())
	if err != nil {
		return protocol.BackupBeginResponse{}, err
	}
	return c.BackupBegin(context.Background(), protocol.BackupBeginRequest{PolicyVersion: p.Version, Trigger: protocol.BackupTriggerNow})
}

// chunks zerlegt Daten wie der Agent.
func chunks(t *testing.T, kind byte, data []byte) []protocol.BackupChunk {
	t.Helper()
	c := chunker.New(bytes.NewReader(data))
	var out []protocol.BackupChunk
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, protocol.BackupChunk{Kind: kind, Hash: sha256.Sum256(b), Data: append([]byte(nil), b...)})
	}
}

func hexes(cs []protocol.BackupChunk) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = hex.EncodeToString(c.Hash[:])
	}
	return out
}

func packBytes(t *testing.T, cs []protocol.BackupChunk) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, c := range cs {
		if err := protocol.WriteBackupChunk(&b, c); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// manifestChunks schreibt ein Manifest mit einer Datei aus data.
func manifestChunks(t *testing.T, pc, snap backup.ID, data []protocol.BackupChunk, size int) ([]protocol.BackupChunk, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: pc, Created: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	hs := make([]backup.Hash, len(data))
	for i, c := range data {
		hs[i] = c.Hash
	}
	if err := w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(manifest.Entry{ID: 2, Parent: 1, Kind: manifest.File, Name: "daten.bin", Size: int64(size), Chunks: hs}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return chunks(t, protocol.BackupChunkManifest, buf.Bytes()), buf.Bytes()
}

func apiErr(err error) *client.APIError {
	var ae *client.APIError
	if errors.As(err, &ae) {
		return ae
	}
	return &client.APIError{}
}

func randomBytes(n int, seed uint64) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewPCG(seed, seed))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestBackupUploadRun(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	cA, pcA := e.pcClient(true)
	cB, _ := e.pcClient(true)
	cOff, _ := e.pcClient(false)

	// Ohne aktive Sicherung: abgewiesen (E21).
	if _, err := cOff.BackupBegin(ctx, protocol.BackupBeginRequest{PolicyVersion: "x", Trigger: protocol.BackupTriggerNow}); apiErr(err).Code != protocol.ErrCodeBackupOff {
		t.Errorf("ohne Sicherung: %v", err)
	}
	// Veraltete Sicherungs-Policy.
	if _, err := cA.BackupBegin(ctx, protocol.BackupBeginRequest{PolicyVersion: "alt", Trigger: protocol.BackupTriggerNow}); apiErr(err).Code != protocol.ErrCodeBackupPolicy {
		t.Errorf("alte Policy: %v", err)
	}
	ra, err := begin(t, cA)
	if err != nil || ra.LastManifest != "" || ra.LimitBytes != 0 {
		t.Fatalf("Beginn A: %+v %v", ra, err)
	}

	data := randomBytes(3<<20, 1)
	dc := chunks(t, protocol.BackupChunkData, data)
	missing, err := cA.BackupHave(ctx, ra.RunID, hexes(dc))
	if err != nil || len(missing) != len(dc) {
		t.Fatalf("Abgleich vorher: %v %v", missing, err)
	}
	// Falscher Hash weist den Pack ab.
	bad := append([]protocol.BackupChunk(nil), dc[0])
	bad[0].Hash[0] ^= 1
	if _, err := cA.BackupPack(ctx, ra.RunID, packBytes(t, bad)); apiErr(err).Status != http.StatusBadRequest {
		t.Errorf("falscher Hash: %v", err)
	}
	pr, err := cA.BackupPack(ctx, ra.RunID, packBytes(t, dc))
	if err != nil || pr.Chunks != len(dc) || pr.Stored != len(dc) || pr.Uploaded != int64(len(data)) {
		t.Fatalf("Pack: %+v %v", pr, err)
	}
	// Ein anderer PC kann den Lauf nicht benutzen.
	if _, err := cB.BackupHave(ctx, ra.RunID, hexes(dc)); apiErr(err).Code != protocol.ErrCodeBackupRun {
		t.Errorf("fremder Lauf: %v", err)
	}
	snapA, _ := backup.NewID()
	mc, mraw := manifestChunks(t, pcA, snapA, dc, len(data))
	if _, err := cA.BackupPack(ctx, ra.RunID, packBytes(t, mc)); err != nil {
		t.Fatal(err)
	}
	cr, err := cA.BackupCommit(ctx, ra.RunID, protocol.BackupCommitRequest{Manifest: hexes(mc)})
	sum := sha256.Sum256(mraw)
	if err != nil || cr.Snapshot != snapA.String() || cr.Files != 1 || cr.ManifestSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("Abschluss: %+v %v", cr, err)
	}
	// Nach dem Abschluss ist der Lauf zu.
	if _, err := cA.BackupHave(ctx, ra.RunID, hexes(dc)); apiErr(err).Code != protocol.ErrCodeBackupRun {
		t.Errorf("Lauf nach dem Abschluss: %v", err)
	}

	// B hat dieselben Daten, sieht sie aber als fehlend (I12) und lädt sie
	// hoch; gespeichert werden sie nicht noch einmal.
	rb, err := begin(t, cB)
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := cB.BackupHave(ctx, rb.RunID, hexes(dc)); err != nil || len(missing) != len(dc) {
		t.Errorf("Abgleich B: %v %v", missing, err)
	}
	pr, err = cB.BackupPack(ctx, rb.RunID, packBytes(t, dc))
	if err != nil || pr.Stored != 0 || pr.Chunks != len(dc) {
		t.Errorf("Pack B: %+v %v", pr, err)
	}
	// Abbruch, dann neuer Lauf: Das Hochgeladene gilt noch (I23).
	if err := cB.BackupEnd(ctx, rb.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "battery"}); err != nil {
		t.Fatal(err)
	}
	rb2, err := begin(t, cB)
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := cB.BackupHave(ctx, rb2.RunID, hexes(dc)); err != nil || len(missing) != 0 {
		t.Errorf("nach Abbruch: %v %v", missing, err)
	}

	// Höchstens 2 Läufe zugleich (I17): Der zweite Lauf von A wäre der
	// dritte.
	ra2, err := begin(t, cA)
	if err != nil {
		t.Fatalf("zweiter Lauf A: %v", err)
	}
	if ra2.LastManifest != cr.ManifestSHA256 || ra2.LimitBytes < backuprun.DefaultMinLimit {
		t.Errorf("zweiter Lauf A: %+v", ra2)
	}
	cC, _ := e.pcClient(true)
	if _, err := begin(t, cC); apiErr(err).Code != protocol.ErrCodeBackupBusy || apiErr(err).RetryAfter != protocol.BackupRetryAfter {
		t.Errorf("dritter Lauf: %v", err)
	}
	cB.BackupEnd(ctx, rb2.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "window_end"})

	// Unter 5 % frei: keine neuen Sicherungen (S10).
	e.free = 0.01
	if _, err := begin(t, cC); apiErr(err).Code != protocol.ErrCodeBackupNoSpace {
		t.Errorf("voll: %v", err)
	}
	e.free = 0.5

	runs, err := e.store.BackupRuns(ctx, cB.Identity().AgentID, 10)
	if err != nil || len(runs) != 2 || runs[0].Status != store.BackupAborted || runs[1].Reason != "battery" || runs[1].Uploaded != int64(len(data)) {
		t.Errorf("Läufe B: %+v %v", runs, err)
	}
}

// Höchstmenge je Lauf (I23): Darüber wird der Lauf angehalten, das schon
// Hochgeladene bleibt.
func TestBackupRunLimit(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	data := randomBytes(1<<20, 2)
	dc := chunks(t, protocol.BackupChunkData, data)
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := backup.NewID()
	mc, _ := manifestChunks(t, pc, snap, dc, len(data))
	if _, err := c.BackupPack(ctx, r.RunID, packBytes(t, append(append([]protocol.BackupChunk{}, dc...), mc...))); err != nil {
		t.Fatal(err)
	}
	if _, err := c.BackupCommit(ctx, r.RunID, protocol.BackupCommitRequest{Manifest: hexes(mc)}); err != nil {
		t.Fatal(err)
	}
	// Üblich ist jetzt gut 1 MiB; mit kleiner Mindestmenge greift das
	// Dreifache.
	e.bk.MinLimit = 1
	r, err = begin(t, c)
	if err != nil || r.LimitBytes == 0 || r.LimitBytes > 4<<20 {
		t.Fatalf("Höchstmenge: %+v %v", r, err)
	}
	big := chunks(t, protocol.BackupChunkData, randomBytes(8<<20, 3))
	_, err = c.BackupPack(ctx, r.RunID, packBytes(t, big))
	if apiErr(err).Code != protocol.ErrCodeBackupLimit {
		t.Fatalf("über der Höchstmenge: %v", err)
	}
	runs, _ := e.store.BackupRuns(ctx, c.Identity().AgentID, 1)
	if len(runs) != 1 || runs[0].Status != store.BackupHalted || runs[0].Uploaded == 0 {
		t.Errorf("angehalten: %+v", runs)
	}
	// Der nächste Lauf lädt das schon Angenommene nicht neu.
	r, err = begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := c.BackupHave(ctx, r.RunID, hexes(big))
	if err != nil || len(missing) == 0 || len(missing) == len(big) {
		t.Errorf("nach dem Anhalten: %d von %d fehlen, %v", len(missing), len(big), err)
	}
}

// Ohne Läufe gibt der Dienst Repository und Sperre wieder frei, damit die
// Wartung laufen kann.
func TestBackupReleasesLock(t *testing.T) {
	e := newBackupEnv(t)
	c, _ := e.pcClient(true)
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.Lock(e.data); !errors.Is(err, backuprepo.ErrBusy) {
		t.Fatalf("Sperre während des Laufs: %v", err)
	}
	c.BackupEnd(context.Background(), r.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "shutdown"})
	e.bk.Hold = 0
	e.bk.Sweep(context.Background())
	e.bk.Sweep(context.Background())
	unlock, err := backuprepo.Lock(e.data)
	if err != nil {
		t.Fatalf("Sperre nach dem Lauf: %v", err)
	}
	// Läuft die Wartung, muss ein neuer Lauf warten.
	if _, err := begin(t, c); apiErr(err).Code != protocol.ErrCodeBackupBusy {
		t.Errorf("während der Wartung: %v", err)
	}
	unlock()
}

// Beim Beenden (I18) bleibt das Hochgeladene, der Lauf endet als
// abgebrochen und neue Anfragen warten.
func TestBackupClose(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, _ := e.pcClient(true)
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	dc := chunks(t, protocol.BackupChunkData, randomBytes(1<<20, 4))
	if _, err := c.BackupPack(ctx, r.RunID, packBytes(t, dc)); err != nil {
		t.Fatal(err)
	}
	e.bk.Close(ctx)
	if _, err := c.BackupHave(ctx, r.RunID, hexes(dc)); apiErr(err).Code != protocol.ErrCodeBackupBusy {
		t.Errorf("nach dem Beenden: %v", err)
	}
	runs, _ := e.store.BackupRuns(ctx, c.Identity().AgentID, 1)
	if len(runs) != 1 || runs[0].Status != store.BackupAborted || runs[0].Reason != "server_stop" {
		t.Errorf("Lauf: %+v", runs)
	}
	unlock, err := backuprepo.Lock(e.data)
	if err != nil {
		t.Fatalf("Sperre nach dem Beenden: %v", err)
	}
	unlock()
	// Ein neuer Dienst findet die Chunks als eigene wieder.
	e.bk = backuprun.New(e.data, e.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.bk.DiskSpace = func(string) (uint64, uint64, error) { return 500, 1000, nil }
	e.api.Backup = e.bk
	r, err = begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := c.BackupHave(ctx, r.RunID, hexes(dc)); err != nil || len(missing) != 0 {
		t.Errorf("nach dem Neustart: %v %v", missing, err)
	}
}

// Der Sicherungslauf des Agents gegen den echten Server: Das Manifest
// besteht CommitAs, der zweite Lauf nutzt die lokale Kopie (I22).
func TestBackupJobEndToEnd(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	vol := t.TempDir()
	for name, data := range map[string][]byte{
		`Users\anna\Dokumente\gross.bin`: randomBytes(5<<20, 5),
		`Users\anna\Dokumente\notiz.txt`: []byte("notiz"),
		`Daten\leer.txt`:                 nil,
	} {
		p := filepath.Join(vol, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state := t.TempDir()
	run := func() backupjob.Result {
		t.Helper()
		pol, err := c.BackupPolicy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.BackupBegin(ctx, protocol.BackupBeginRequest{PolicyVersion: pol.Version, Trigger: protocol.BackupTriggerSchedule})
		if err != nil {
			t.Fatal(err)
		}
		j := &backupjob.Job{Server: c, Run: r, PC: pc, Policy: pol, FS: backupjob.WinFS{}, State: state, Created: time.Now(),
			Volumes: []backupjob.Volume{{GUID: "11111111-2222-3333-4444-555555555555", Label: "T:", Drive: 'T', Root: `\\?\` + vol}},
			Match:   backupjob.MatchConfig{SystemDrive: 'C'}}
		res, err := j.Execute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	r1 := run()
	if r1.Report.Read.Files != 3 || r1.Report.Stored == 0 {
		t.Errorf("erster Lauf: %+v", r1.Report)
	}
	r2 := run()
	if r2.Report.Reused.Files != 3 || r2.Report.Read.Files != 0 || r2.Report.Uploaded > r2.Report.ManifestBytes {
		t.Errorf("zweiter Lauf: %+v", r2.Report)
	}
	last, err := e.store.LastBackupDone(ctx, c.Identity().AgentID)
	if err != nil || last.Snapshot != r2.Snapshot || last.ManifestSHA256 != r2.ManifestSHA256 {
		t.Errorf("letzter Stand: %+v %v", last, err)
	}
}

// Lesen fürs Webinterface (B5) teilt das Repository mit einem laufenden
// Lauf und öffnet es sonst selbst; danach gibt Sweep es wieder frei.
func TestBackupRead(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, _ := e.pcClient(true)
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	var during *repo.Store
	if err := e.bk.Read(ctx, func(rs *repo.Store) error { during = rs; return nil }); err != nil || during == nil {
		t.Fatalf("während des Laufs: %v", err)
	}
	c.BackupEnd(ctx, r.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "shutdown"})
	e.bk.Hold = 0
	e.bk.Sweep(ctx)
	e.bk.Sweep(ctx)
	if err := e.bk.Read(ctx, func(rs *repo.Store) error {
		if _, err := backuprepo.Lock(e.data); !errors.Is(err, backuprepo.ErrBusy) {
			t.Errorf("Sperre beim Lesen: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("ohne Lauf: %v", err)
	}
	e.bk.Sweep(ctx)
	e.bk.Sweep(ctx)
	unlock, err := backuprepo.Lock(e.data)
	if err != nil {
		t.Fatalf("Sperre nach dem Lesen: %v", err)
	}
	defer unlock()
	if err := e.bk.Read(ctx, func(*repo.Store) error { return nil }); err == nil {
		t.Error("Lesen während der Wartung")
	}
}

// Änderungen aus dem Webinterface (Write) gehen auch, solange das
// Repository nach einem Lauf noch offen ist, aber nicht während eines Laufs;
// solange sie laufen, beginnt keiner.
func TestBackupWrite(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, _ := e.pcClient(true)
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.bk.Write(ctx, func(*repo.Store) error { return nil }); err == nil {
		t.Fatal("Änderung während eines Laufs")
	}
	c.BackupEnd(ctx, r.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "shutdown"})
	// Das Repository ist noch offen (Hold), die Sperre belegt.
	if _, err := backuprepo.Lock(e.data); !errors.Is(err, backuprepo.ErrBusy) {
		t.Fatalf("Sperre nach dem Lauf: %v", err)
	}
	ran := false
	if err := e.bk.Write(ctx, func(rs *repo.Store) error {
		ran = true
		if _, err := begin(t, c); apiErr(err).Code != protocol.ErrCodeBackupBusy {
			t.Errorf("Lauf während der Änderung: %v", err)
		}
		return nil
	}); err != nil || !ran {
		t.Fatalf("nach dem Lauf: %v", err)
	}
	if _, err := begin(t, c); err != nil {
		t.Fatalf("Lauf nach der Änderung: %v", err)
	}
}

// Der Vermerk für original kommt ins Audit-Log, und der Server merkt sich
// sein Ende, höchstens 24 Stunden ab jetzt (S17).
func TestRestoreAllowReport(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, _ := e.pcClient(false)
	at := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	if err := c.RestoreAllow(ctx, protocol.RestoreAllow{SetAt: at, Until: at.Add(protocol.RestoreAllowFor), By: `PC-01\admin`}); err != nil {
		t.Fatal(err)
	}
	if err := c.RestoreAllow(ctx, protocol.RestoreAllow{SetAt: at.Add(time.Hour), By: `PC-01\admin`}); err != nil {
		t.Fatal(err)
	}
	if err := c.RestoreAllow(ctx, protocol.RestoreAllow{SetAt: at, Until: at.Add(48 * time.Hour), By: `PC-01\admin`}); apiErr(err).Code != "invalid_request" {
		t.Fatalf("48 Stunden: %v", err)
	}
	entries, err := e.store.AuditFor(ctx, []string{"backup.restore-allow"}, 5)
	if err != nil || len(entries) != 2 || !strings.Contains(entries[1].Detail, `gesetzt von PC-01\admin, gilt bis 2026-12-23 20:00 UTC`) ||
		!strings.Contains(entries[0].Detail, "aufgehoben") || entries[0].Target != c.Identity().AgentID {
		t.Fatalf("Audit-Log: %+v %v", entries, err)
	}
	until := func() time.Time {
		a, err := e.store.GetAgent(ctx, c.Identity().AgentID)
		if err != nil {
			t.Fatal(err)
		}
		return a.RestoreUntil
	}
	if !until().IsZero() {
		t.Errorf("nach dem Aufheben: %v", until())
	}
	// Die Uhr des PCs geht vor.
	at = e.clock.now().Add(300 * time.Hour)
	if err := c.RestoreAllow(ctx, protocol.RestoreAllow{SetAt: at, Until: at.Add(protocol.RestoreAllowFor), By: `PC-01\admin`}); err != nil {
		t.Fatal(err)
	}
	if left := until().Sub(e.clock.now()); left <= 23*time.Hour || left > protocol.RestoreAllowFor {
		t.Errorf("Uhr des PCs geht vor: noch %v", left)
	}
}
