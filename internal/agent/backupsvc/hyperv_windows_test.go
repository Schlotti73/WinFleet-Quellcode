//go:build windows

package backupsvc

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/hypervhost"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func testVM(n, name, state string, guest bool, files ...string) hyperv.VM {
	return hyperv.VM{ID: "0a1b2c3d-0000-4000-8000-00000000000" + n, Name: name, Generation: 2, Version: "12.0", State: state,
		GuestBackup: guest, ConfigPath: `T:\VMs`, SnapshotPath: `T:\VMs`,
		Disks: []hyperv.Disk{{Slot: hyperv.Slot{Controller: "SCSI"}, Path: files[0]}}, Files: files}
}

// files liefert den Inhalt der Dateien im Volume Hyper-V des letzten Stands.
func (e *env) hyperVFiles(t *testing.T) map[string][]byte {
	t.Helper()
	// Das Manifest liegt als lokale Kopie beim Agent.
	f, err := os.Open(filepath.Join(e.s.State, "manifest", "last.manifest"))
	if err != nil {
		l, _ := filepath.Glob(filepath.Join(e.s.State, "manifest", "*"))
		t.Fatal(err, l)
	}
	defer f.Close()
	mr, err := manifest.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	var vol uint64
	for {
		x, err := mr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if x.Kind == manifest.Volume && x.Name == hyperv.VolumeGUID {
			vol = x.ID
		}
		if x.Kind == manifest.File && x.Parent == vol && vol != 0 {
			var b bytes.Buffer
			for _, h := range x.Chunks {
				b.Write(e.c.own[backup.Hash(h)])
			}
			out[x.Name] = b.Bytes()
		}
	}
}

func TestHyperV(t *testing.T) {
	e := newEnv(t)
	root := filepath.Join(filepath.Dir(e.s.State), "vol", "VMs")
	os.MkdirAll(root, 0o755)
	for _, n := range []string{"a.vhdx", "b.vhdx", "c.vhdx"} {
		os.WriteFile(filepath.Join(root, n), []byte(n), 0o644)
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := hex.EncodeToString(priv.PublicKey().Bytes())
	e.setPolicy(func(p *protocol.BackupPolicy) { p.HyperV, p.GuardianKey = true, key })

	running := testVM("1", "Läuft", hyperv.StateRunning, true, `T:\VMs\a.vhdx`)
	running.TPM = true
	mute := testVM("2", "ohne Dienst", hyperv.StateRunning, false, `T:\VMs\b.vhdx`, `T:\VMs\weg.avhdx`, `\\srv\vms\x.vhdx`)
	off := testVM("3", "aus", hyperv.StateOff, false, `T:\VMs\c.vhdx`)
	split := testVM("4", "verteilt", hyperv.StateRunning, true, `T:\VMs\a.vhdx`)
	split.SnapshotPath = `U:\VMs`
	info := hypervhost.Info{Host: hyperv.Host{Name: "PC-01"}, VMs: []hyperv.VM{running, mute, off, split}, NeedsGuardian: true, Errors: []string{"VM x nicht lesbar"}}
	var err error
	if info.Guardian, err = hyperv.Seal(priv.PublicKey().Bytes(), "PC-01", []hyperv.Certificate{{Thumbprint: "AB"}}, hyperv.Secret{PFX: []byte("p"), Password: "q"}); err != nil {
		t.Fatal(err)
	}
	host, hvErr, asked := true, error(nil), 0
	e.s.HyperVHost = func() bool { return host }
	// Ohne Prüfpunkte: Der Writer muss übernehmen, wo er es kann.
	h1 := &fakeHyperV{t: t, read: func(k string) (hypervhost.Info, error) {
		asked++
		if k != key {
			t.Errorf("Schlüssel %q", k)
		}
		in := info
		in.VMs = slices.Clone(info.VMs)
		return in, hvErr
	}, create: func(ids []string) (map[string]hypervhost.Created, error) {
		m := map[string]hypervhost.Created{}
		for _, id := range ids {
			m[id] = hypervhost.Created{Error: "abgelehnt"}
		}
		return m, nil
	}}
	e.s.OpenHyperV = h1.open
	e.setup = func(s *vss.Set) {
		s.HyperVWriter, s.Selected = true, map[string]string{}
		for _, id := range e.opt.VMs {
			s.Selected[id] = "Online"
		}
	}
	run := func() {
		t.Helper()
		if _, err := e.s.Request(cmdID); err != nil {
			t.Fatal(err)
		}
		if _, ok := e.tick(); !ok {
			t.Fatal("kein Lauf")
		}
	}

	// Ein anderes Skript läuft: nichts beginnen, später erneut.
	h1.busy = true
	run()
	if len(e.c.begins) != 0 || e.s.st.NotBefore.IsZero() {
		t.Fatal("trotz laufendem Skript begonnen")
	}
	h1.busy = false

	run()
	if !e.opt.Select || !slices.Equal(e.opt.VMs, []string{running.ID}) {
		t.Fatalf("Auswahl %+v", e.opt)
	}
	h := e.c.report.HyperV
	if h == nil || len(h.VMs) != 4 || h.Guardian != protocol.GuardianSealed || len(h.Notes) != 3 {
		t.Fatalf("%+v", h)
	}
	for i, w := range []struct {
		cons, why string
		files     int64
		missing   int
	}{{hyperv.ConsistencyWriter, "", 1, 0}, {hyperv.ConsistencyCrash, hyperv.ReasonNoGuest, 1, 2},
		{hyperv.ConsistencyOff, "", 1, 0}, {hyperv.ConsistencyCrash, hyperv.ReasonCheckpoint, 1, 0}} {
		v := h.VMs[i]
		if v.Consistency != w.cons || v.Reason != w.why || v.Files != w.files || v.MissingTotal != w.missing {
			t.Errorf("%s: %+v", v.Name, v)
		}
	}
	if h.VMs[1].Missing[1] != `\\srv\vms\x.vhdx` {
		t.Errorf("fehlend %q", h.VMs[1].Missing)
	}
	files := e.hyperVFiles(t)
	d, err := hyperv.Parse(bytes.NewReader(files[hyperv.FileName(running.ID)]))
	if err != nil || d.VM.Name != "Läuft" || d.Consistency != hyperv.ConsistencyWriter || d.Host.Name != "PC-01" ||
		len(d.Places) != 1 || d.Places[0] != (hyperv.Place{Path: `T:\VMs\a.vhdx`, Volume: volGUID, Rel: `VMs\a.vhdx`}) {
		t.Fatalf("%+v %v", d, err)
	}
	g, err := hyperv.ParseGuardian(files[hyperv.GuardianName])
	if err != nil {
		t.Fatal(err)
	}
	if s, err := g.Open(priv); err != nil || s.Password != "q" {
		t.Fatal(err)
	}

	// Writer mit Fehler: alle laufenden VMs nur wie nach einem Stromausfall.
	setup := e.setup
	e.setup = func(s *vss.Set) {
		setup(s)
		s.Writers = append(s.Writers, vss.Writer{ID: hyperv.WriterID, State: "failed_at_freeze"})
	}
	run()
	if v := e.c.report.HyperV.VMs[0]; v.Consistency != hyperv.ConsistencyCrash || v.Reason != hyperv.ReasonCheckpoint {
		t.Fatalf("%+v", v)
	}

	if h1.held || len(e.s.left) != 0 {
		t.Fatalf("Runner gehalten %v, übrig %+v", h1.held, e.s.left)
	}

	// VMs nicht lesbar: Der Lauf sichert die Dateien trotzdem.
	hvErr = errors.New("vmms\r\nsteht")
	run()
	if h := e.c.report.HyperV; h.Error != "vmms steht" || len(h.VMs) != 0 || len(e.opt.VMs) != 0 || !e.opt.Select {
		t.Fatalf("%+v %+v", h, e.opt)
	}

	// Abgeschaltet: keine Abfrage, aber weiter mit Auswahl, damit der Writer
	// keine VM anhält.
	hvErr = nil
	n := asked
	e.setPolicy(func(p *protocol.BackupPolicy) { p.HyperV = false })
	run()
	if asked != n || e.c.report.HyperV != nil || !e.opt.Select || len(e.opt.VMs) != 0 {
		t.Fatalf("%d %+v %+v", asked-n, e.c.report.HyperV, e.opt)
	}
	// Kein Hyper-V-Host: wie bisher ohne Auswahl.
	host = false
	e.setPolicy(func(p *protocol.BackupPolicy) { p.HyperV, p.GuardianKey = true, key })
	run()
	if asked != n || e.opt.Select || e.c.report.HyperV != nil {
		t.Fatal("kein Host, aber abgefragt")
	}
}

func TestSameVolume(t *testing.T) {
	vols := []vss.Volume{{Name: `\\?\Volume{c}\`, GUID: "c", Paths: []string{`C:\`}}, {Name: `\\?\Volume{d}\`, GUID: "d", Paths: []string{`D:\`}}}
	for _, c := range []struct {
		snap, disk string
		want       bool
	}{{`C:\a`, `C:\b.vhdx`, true}, {`C:\a`, `D:\b.vhdx`, false}, {`\\srv\a`, `\\srv\b.vhdx`, false}, {`C:\a`, "", true}} {
		if got := sameVolume(&hyperv.VM{SnapshotPath: c.snap, Disks: []hyperv.Disk{{Path: c.disk}}}, vols); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// fakeHyperV bildet hypervhost.Session nach.
type fakeHyperV struct {
	t         *testing.T
	busy      bool
	held      bool
	log       []string
	read      func(key string) (hypervhost.Info, error)
	create    func(ids []string) (map[string]hypervhost.Created, error)
	remove    func(l []hypervhost.Checkpoint) ([]hypervhost.Checkpoint, error)
	removeCtx error
}

func (f *fakeHyperV) open() (HyperV, error) {
	if f.busy {
		return nil, hypervhost.ErrBusy
	}
	if f.held {
		f.t.Error("Runner zweimal reserviert")
	}
	f.held = true
	return f, nil
}

func (f *fakeHyperV) Read(_ context.Context, key string) (hypervhost.Info, error) {
	f.log = append(f.log, "read")
	return f.read(key)
}

func (f *fakeHyperV) Create(_ context.Context, ids []string) (map[string]hypervhost.Created, error) {
	f.log = append(f.log, "create")
	return f.create(ids)
}

func (f *fakeHyperV) Remove(ctx context.Context, l []hypervhost.Checkpoint, _ time.Time) ([]hypervhost.Checkpoint, error) {
	ids := []string{}
	for _, c := range l {
		ids = append(ids, c.VM[len(c.VM)-1:]+":"+c.ID)
	}
	f.log = append(f.log, "remove "+strings.Join(ids, ","))
	f.removeCtx = ctx.Err()
	if f.remove != nil {
		return f.remove(l)
	}
	return nil, nil
}

func (f *fakeHyperV) Release() { f.held = false }

const cpID = "0a1b2c3d-0000-4000-8000-0000000000ff"

// withCheckpoint ist die VM, wie das Skript sie nach dem Prüfpunkt beschreibt.
func withCheckpoint(v hyperv.VM) *hyperv.VM {
	base := v.Disks[0].Path
	act := strings.TrimSuffix(base, ".vhdx") + "_neu.avhdx"
	v.Disks = []hyperv.Disk{{Slot: v.Disks[0].Slot, Path: act, Chain: []hyperv.Image{{Path: act, Parent: base}, {Path: base}}}}
	v.Checkpoints = []hyperv.Checkpoint{{ID: cpID, Name: "Sicherung", Type: "Recovery", Disks: []string{base}}}
	v.Files = []string{act, base, `T:\VMs\Snapshots\` + strings.ToUpper(cpID) + ".vmcx"}
	return &v
}

func checkpointEnv(t *testing.T) (*env, *fakeHyperV, func()) {
	e := newEnv(t)
	root := filepath.Join(filepath.Dir(e.s.State), "vol", "VMs")
	os.MkdirAll(filepath.Join(root, "Snapshots"), 0o755)
	for _, n := range []string{"a.vhdx", "a_neu.avhdx", "b.vhdx", `Snapshots\` + strings.ToUpper(cpID) + ".vmcx"} {
		os.WriteFile(filepath.Join(root, n), []byte(n), 0o644)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) { p.HyperV = true })
	a := testVM("1", "geht", hyperv.StateRunning, true, `T:\VMs\a.vhdx`)
	b := testVM("2", "geht nicht", hyperv.StateRunning, true, `T:\VMs\b.vhdx`)
	f := &fakeHyperV{t: t}
	f.read = func(string) (hypervhost.Info, error) {
		return hypervhost.Info{Host: hyperv.Host{Name: "PC-01"}, VMs: []hyperv.VM{a, b}}, nil
	}
	f.create = func([]string) (map[string]hypervhost.Created, error) {
		return map[string]hypervhost.Created{a.ID: {ID: cpID, VM: withCheckpoint(a)}, b.ID: {Error: "Gast antwortet nicht"}}, nil
	}
	e.s.HyperVHost = func() bool { return true }
	e.s.OpenHyperV = f.open
	e.onSnap = func() {
		if !f.held {
			t.Error("Runner beim Snapshot frei")
		}
		f.log = append(f.log, "snap")
	}
	return e, f, func() {
		t.Helper()
		f.log = nil
		if _, err := e.s.Request(cmdID); err != nil {
			t.Fatal(err)
		}
		if _, ok := e.tick(); !ok {
			t.Fatal("kein Lauf")
		}
		if f.held {
			t.Error("Runner nach dem Lauf noch reserviert")
		}
	}
}

func (e *env) savedCheckpoints(t *testing.T) []hypervhost.Checkpoint {
	t.Helper()
	s := &Service{State: e.s.State, Policy: e.s.Policy}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	return s.left
}

func TestCheckpoint(t *testing.T) {
	e, f, run := checkpointEnv(t)
	create := f.create
	f.create = func(ids []string) (map[string]hypervhost.Created, error) {
		// Der Vermerk steht auf der Platte, bevor Hyper-V etwas anlegt.
		if l := e.savedCheckpoints(t); len(l) != 2 || l[0].ID != "" || !l[0].To.After(l[0].From) {
			t.Errorf("Vermerk vorher %+v", l)
		}
		return create(ids)
	}
	run()
	if got := strings.Join(f.log, " "); got != "read create snap remove 1:"+cpID {
		t.Fatalf("Reihenfolge %q", got)
	}
	if len(e.savedCheckpoints(t)) != 0 {
		t.Error("Vermerk nach dem Löschen noch da")
	}
	h := e.c.report.HyperV
	if v := h.VMs[0]; v.Consistency != hyperv.ConsistencyCheckpoint || v.Reason != "" || v.Files != 3 || v.MissingTotal != 0 {
		t.Errorf("%+v", v)
	}
	if v := h.VMs[1]; v.Consistency != hyperv.ConsistencyCrash || v.Reason != hyperv.ReasonCheckpoint {
		t.Errorf("%+v", v)
	}
	if len(h.Notes) != 1 || !strings.Contains(h.Notes[0], "Gast antwortet nicht") {
		t.Errorf("Hinweise %q", h.Notes)
	}
	// Nur für den Writer, was keinen Prüfpunkt hat.
	if len(e.opt.VMs) != 1 || !strings.HasSuffix(e.opt.VMs[0], "2") {
		t.Errorf("Auswahl %q", e.opt.VMs)
	}
	d, err := hyperv.Parse(bytes.NewReader(e.hyperVFiles(t)[hyperv.FileName(h.VMs[0].ID)]))
	if err != nil {
		t.Fatal(err)
	}
	if d.Recovery == nil || d.Recovery.ID != cpID || len(d.Recovery.Files) != 2 || d.Recovery.Disks[0].Path != `T:\VMs\a_neu.avhdx` ||
		d.VM.Disks[0].Path != `T:\VMs\a.vhdx` || len(d.VM.Checkpoints) != 0 || len(d.Places) != 3 {
		t.Fatalf("%+v", d)
	}
}

func TestCheckpointFailures(t *testing.T) {
	// Das Skript bricht ab: vor dem Snapshot aufräumen, was entstanden sein kann.
	e, f, run := checkpointEnv(t)
	create := f.create
	f.create = func([]string) (map[string]hypervhost.Created, error) { return nil, errors.New("Zeitlimit") }
	f.remove = func(l []hypervhost.Checkpoint) ([]hypervhost.Checkpoint, error) { return l, nil }
	run()
	if got := strings.Join(f.log, " "); got != "read create remove 1:,2: snap remove 1:,2:" {
		t.Fatalf("Reihenfolge %q", got)
	}
	h := e.c.report.HyperV
	if h.VMs[0].Reason != hyperv.ReasonCheckpoint || len(h.Notes) != 3 || len(e.savedCheckpoints(t)) != 2 {
		t.Fatalf("%+v", h)
	}
	// Solange einer übrig ist, kommt an dieser VM kein zweiter dazu.
	f.create = func([]string) (map[string]hypervhost.Created, error) { t.Error("angelegt"); return nil, nil }
	run()
	if e.c.report.HyperV.VMs[0].Consistency != hyperv.ConsistencyCrash {
		t.Error(e.c.report.HyperV.VMs[0])
	}

	// Aufräumen nach einem Neustart, ohne Policy und erst wieder nach Retry.
	e.on = false
	s := &Service{State: e.s.State, Policy: e.s.Policy, Now: e.clock, OpenHyperV: f.open}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	f.log, f.busy = nil, true
	s.tidyCheckpoints(t.Context())
	f.busy = false
	s.tidyCheckpoints(t.Context())
	if len(f.log) != 0 {
		t.Fatalf("zu früh %q", f.log)
	}
	e.advance(2 * s.Retry)
	f.remove = nil
	s.tidyCheckpoints(t.Context())
	s.tidyCheckpoints(t.Context())
	if got := strings.Join(f.log, " "); got != "remove 1:,2:" || len(e.savedCheckpoints(t)) != 0 || f.held {
		t.Fatalf("%q %+v", got, s.left)
	}

	// Snapshot scheitert: trotzdem löschen.
	e, f, run = checkpointEnv(t)
	e.snapErr = errors.New("VSS")
	run()
	if got := strings.Join(f.log, " "); got != "read create snap remove 1:"+cpID || len(e.s.left) != 0 {
		t.Fatalf("%q", got)
	}

	// Der Dienst endet nach dem Anlegen: Das Löschen läuft noch.
	e, f, _ = checkpointEnv(t)
	create = f.create
	ctx, cancel := context.WithCancel(t.Context())
	f.create = func(ids []string) (map[string]hypervhost.Created, error) { cancel(); return create(ids) }
	e.snapErr = context.Canceled
	e.s.Request(cmdID)
	tr, ok := e.s.due()
	if !ok {
		t.Fatal("kein Lauf")
	}
	e.s.run(ctx, tr)
	if f.log[len(f.log)-1] != "remove 1:"+cpID || f.removeCtx != nil || len(e.s.left) != 0 {
		t.Fatalf("%q %v", f.log, f.removeCtx)
	}

	// Ohne Vermerk kein Prüfpunkt.
	e, f, run = checkpointEnv(t)
	os.Mkdir(filepath.Join(e.s.State, checkpointsFile), 0o700)
	f.create = func([]string) (map[string]hypervhost.Created, error) { t.Error("angelegt"); return nil, nil }
	run()
	if v := e.c.report.HyperV.VMs[0]; v.Reason != hyperv.ReasonCheckpoint {
		t.Errorf("%+v", v)
	}
}
