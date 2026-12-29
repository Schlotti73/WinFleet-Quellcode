package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

const (
	vmOne  = "0a1b2c3d-0000-4000-8000-000000000001"
	vmTwo  = "0a1b2c3d-0000-4000-8000-000000000002"
	cpOne  = "0a1b2c3d-0000-4000-8000-0000000000aa"
	volD   = "dddddddd-0000-4000-8000-000000000000"
	volE   = "eeeeeeee-0000-4000-8000-000000000000"
	oldCPU = "Alte CPU"
)

func testDescription() *hyperv.Description {
	files := []string{`D:\VMs\Büro\Virtual Machines\` + strings.ToUpper(vmOne) + `.vmcx`, `D:\VMs\Büro\Snapshots\` + cpOne + `.vmcx`,
		`D:\VMs\Büro\Virtual Hard Disks\a_1.avhdx`, `D:\VMs\Büro\Virtual Hard Disks\a.vhdx`, `D:\VMs\Vorlagen\basis.vhdx`}
	d := &hyperv.Description{Format: hyperv.Format, Host: hyperv.Host{Name: "HOST-01", Processor: oldCPU, Version: "12.0"}, Taken: now,
		VM: hyperv.VM{ID: vmOne, Name: "Büro 1", Generation: 2, Version: "12.0", State: hyperv.StateRunning, Processors: 1, TPM: true, SecureBoot: true, SecureBootTemplate: "MicrosoftWindows",
			Memory:      hyperv.Memory{Startup: 2 << 30, Dynamic: true, Minimum: 1 << 30, Maximum: 4 << 30},
			StartAction: "Nothing", StopAction: "Save", CheckpointType: "Production", Notes: "Notiz",
			Disks: []hyperv.Disk{{Slot: hyperv.Slot{Controller: "SCSI"}, Path: files[2], Chain: []hyperv.Image{{Path: files[2], Parent: files[3]}, {Path: files[3], Parent: files[4]}, {Path: files[4]}}},
				{Slot: hyperv.Slot{Controller: "SCSI", Location: 1}, Path: "Disk 3", PassThrough: true}},
			DVDs:        []hyperv.DVD{{Slot: hyperv.Slot{Controller: "SCSI", Number: 1, Location: 0}}},
			Adapters:    []hyperv.Adapter{{Name: "Netzwerkkarte", Switch: "Extern", MAC: "00155D010203", VLANMode: "Access", VLAN: 12}},
			Checkpoints: []hyperv.Checkpoint{{ID: cpOne, Name: "vorher", Disks: []string{files[3]}}},
			Devices:     []string{"GpuPartitionAdapter x"}, Files: files},
		Consistency: hyperv.ConsistencyWriter}
	for _, f := range files {
		d.Places = append(d.Places, hyperv.Place{Path: f, Volume: volD, Rel: f[3:]})
	}
	return d
}

// setupVMs legt einen Stand mit der VM Büro 1 an; without nennt einen Pfad,
// der im Stand fehlt. Eine zweite VM hat keine Dateien im Stand.
func setupVMs(t *testing.T, without string) (root, code string, snap backup.ID) {
	t.Helper()
	return setupVM(t, testDescription(), without)
}

func setupVM(t *testing.T, d *hyperv.Description, without string) (root, code string, snap backup.ID) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(base, "repo")
	c, code, err := backuprepo.Init(data, root, now)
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
	snap = backup.ID{0x52}
	sess := s.NewSession()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: snap, PC: backup.ID{0xaa}, Created: now})
	if err != nil {
		t.Fatal(err)
	}
	id := uint64(0)
	add := func(parent uint64, kind manifest.Kind, name, label string, content []byte) uint64 {
		id++
		e := manifest.Entry{ID: id, Parent: parent, Kind: kind, Name: name, Label: label}
		if kind == manifest.File {
			hs, n, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(content))
			if err != nil {
				t.Fatal(err)
			}
			e.Size, e.Chunks = n, hs
		}
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
		return id
	}
	two := testDescription()
	two.VM.ID, two.VM.Name = vmTwo, "leer"
	two.VM.Files, two.Places, two.VM.Disks, two.VM.Checkpoints = []string{`\\nas\x.vhdx`}, nil, nil, nil
	pub, err := decodeHex(c.GuardianKey)
	if err != nil {
		t.Fatal(err)
	}
	g, err := hyperv.Seal(pub, "HOST-01", []hyperv.Certificate{{Thumbprint: "AB", Subject: "CN=x"}}, hyperv.Secret{PFX: []byte("geheim"), Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	vol := add(0, manifest.Volume, hyperv.VolumeGUID, hyperv.VolumeLabel, nil)
	for _, x := range []*hyperv.Description{d, two} {
		b, err := x.Encode()
		if err != nil {
			t.Fatal(err)
		}
		add(vol, manifest.File, hyperv.FileName(x.VM.ID), "", b)
	}
	gb, _ := g.Encode()
	add(vol, manifest.File, hyperv.GuardianName, "", gb)
	dirs := map[string]uint64{"": add(0, manifest.Volume, volD, "D:", nil)}
	// Die .vmrs kam erst nach der Beschreibung dazu, fremd.vmcx gehört nicht dazu.
	all := slices.Clone(d.VM.Files)
	if d.Recovery != nil {
		all = append(all, d.Recovery.Files...)
	}
	all = append(all, `D:\VMs\Büro\Virtual Machines\`+strings.ToUpper(vmOne)+`.vmrs`, `D:\VMs\Büro\Virtual Machines\fremd.vmcx`)
	for _, f := range all {
		if f == without {
			continue
		}
		parts := strings.Split(f[3:], `\`)
		p := ""
		for _, x := range parts[:len(parts)-1] {
			q := strings.TrimPrefix(p+`\`+x, `\`)
			if dirs[q] == 0 {
				dirs[q] = add(dirs[p], manifest.Dir, x, "", nil)
			}
			p = q
		}
		add(dirs[p], manifest.File, parts[len(parts)-1], "", []byte("Inhalt "+f))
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

func TestVMCommands(t *testing.T) {
	root, code, snap := setupVMs(t, "")
	var calls []scriptInput
	host := hostCheck{Versions: []string{"9.0", "12.0"}, Processor: "Neue CPU", Missing: []string{"AB"}}
	var importErr error
	runScript = func(_ context.Context, in scriptInput, out any, _ io.Writer) ([]string, error) {
		calls = append(calls, in)
		var v any = struct{}{}
		switch in.Action {
		case "check":
			v = host
		case "import":
			if importErr != nil {
				return []string{"halb"}, importErr
			}
			v = importResult{ID: in.VM.ID, Name: in.VM.Name, Method: "import"}
		case "mount":
			v = map[string]any{"images": []any{map[string]any{"image": in.Images[0], "volumes": []any{map[string]any{"letter": "X", "label": "Windows", "fs": "NTFS", "size": 1000}}}}}
		}
		b, _ := json.Marshal(v)
		return []string{"aus dem Skript"}, json.Unmarshal(b, out)
	}
	needAdmin = func() error { return nil }
	defer func() { runScript, needAdmin = runVMScript, requireAdmin }()
	call := func(args ...string) (string, error) {
		calls = nil
		var out, errb bytes.Buffer
		err := run(append(args, "-repo", root), strings.NewReader(code+"\n\n"), &out, &errb)
		return out.String(), err
	}

	out, err := call("vms", snap.String())
	if err != nil || !strings.Contains(out, "Büro 1") || !strings.Contains(out, "Guardian-Zertifikate") || !strings.Contains(out, "durchgereichte Platte") || !strings.Contains(out, "im Betrieb gesichert") {
		t.Fatalf("%v\n%s", err, out)
	}

	to := filepath.Join(t.TempDir(), "vm")
	out, err = call("vm", "-to", to, snap.String(), "büro 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0].Action != "check" || !slices.Equal(calls[0].Thumbprints, []string{"AB"}) {
		t.Fatalf("%+v", calls)
	}
	in := calls[1]
	if string(in.PFX) != "geheim" || in.PFXPassword != "pw" || in.Rebuild || in.KeepState || !strings.EqualFold(in.VMCX, filepath.Join(to, "Virtual Machines", vmOne+".vmcx")) {
		t.Fatalf("%+v", in)
	}
	hd := filepath.Join(to, "Virtual Hard Disks")
	want := []string{filepath.Join(hd, "Büro", "Virtual Hard Disks", "a_1.avhdx"), filepath.Join(hd, "Büro", "Virtual Hard Disks", "a.vhdx"), filepath.Join(hd, "Vorlagen", "basis.vhdx")}
	if len(in.Disks) != 1 || !slices.Equal(in.Disks[0].Chain, want) || in.Disks[0].Path != want[0] || len(in.Chains) != 1 || !slices.Equal(in.Chains[0].Chain, want[1:]) || len(in.Paths) != 5 {
		t.Fatalf("%+v\n%+v\n%+v", in.Disks, in.Chains, in.Paths)
	}
	for i, p := range want {
		if b, err := os.ReadFile(p); err != nil || string(b) != "Inhalt "+testDescription().VM.Files[i+2] {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	for _, p := range []string{`Virtual Machines/` + strings.ToUpper(vmOne) + ".vmrs", "Snapshots/" + cpOne + ".vmcx"} {
		if _, err := os.Stat(filepath.Join(to, p)); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(to, "Virtual Machines", "fremd.vmcx")); err == nil {
		t.Error("Datei einer anderen VM kopiert")
	}
	for _, x := range []string{"importiert", "durchgereichte Platte", "GpuPartitionAdapter x", "aus dem Skript"} {
		if !strings.Contains(out, x) {
			t.Errorf("Ausgabe ohne %q:\n%s", x, out)
		}
	}

	// Ziel nicht leer, VM schon da, unbekannte Version, Fehler beim Import.
	if _, err := call("vm", "-to", to, snap.String(), vmOne); !errors.Is(err, backuprepo.ErrTargetNotEmpty) || len(calls) != 0 {
		t.Fatalf("Ziel nicht leer: %v", err)
	}
	host.Exists = true
	next := filepath.Join(t.TempDir(), "vm")
	if _, err := call("vm", "-to", next, snap.String(), vmOne); err == nil || !strings.Contains(err.Error(), "-rebuild") {
		t.Fatalf("VM gibt es schon: %v", err)
	}
	if _, err := os.Stat(next); err == nil {
		t.Error("trotzdem kopiert")
	}
	if _, err := call("vm", "-rebuild", "-to", next, snap.String(), vmOne); err != nil || !calls[1].Rebuild || calls[1].PFX != nil && len(calls[0].Thumbprints) != 0 {
		t.Fatalf("Neuaufbau: %v", err)
	}
	host.Exists, host.Versions = false, []string{"9.0"}
	out, err = call("vm", "-to", filepath.Join(t.TempDir(), "vm"), snap.String(), vmOne)
	if err != nil || !calls[1].Rebuild || !strings.Contains(out, "Konfigurationsversion 12.0") {
		t.Fatalf("ältere Version: %v\n%s", err, out)
	}
	importErr = errors.New("abgelehnt")
	if out, err = call("vm", "-to", filepath.Join(t.TempDir(), "vm"), snap.String(), vmOne); err == nil || !strings.Contains(err.Error(), "liegen vollständig") || !strings.Contains(out, "halb") {
		t.Fatalf("Fehler im Skript: %v\n%s", err, out)
	}
	for _, x := range []string{vmTwo, "gibt es nicht"} {
		if _, err := call("vm", "-to", filepath.Join(t.TempDir(), "vm"), snap.String(), x); err == nil || len(calls) != 0 {
			t.Errorf("%s: %v", x, err)
		}
	}

	// Einzelne Dateien: nur Festplatten, danach ausgehängt.
	to = filepath.Join(t.TempDir(), "files")
	out, err = call("vm-files", "-to", to, snap.String(), vmOne)
	if err != nil || len(calls) != 2 || calls[0].Action != "mount" || calls[1].Action != "dismount" || !strings.Contains(out, `X:\`) {
		t.Fatalf("%v %+v\n%s", err, calls, out)
	}
	if _, err := os.Stat(filepath.Join(to, "Virtual Machines")); err == nil {
		t.Error("vm-files kopiert auch die Konfiguration")
	}
}

func TestVMMissingDisk(t *testing.T) {
	root, code, snap := setupVMs(t, `D:\VMs\Büro\Virtual Hard Disks\a.vhdx`)
	needAdmin = func() error { return nil }
	defer func() { needAdmin = requireAdmin }()
	for _, c := range []string{"vm", "vm-files"} {
		err := run([]string{c, "-repo", root, "-to", filepath.Join(t.TempDir(), "x"), snap.String(), vmOne}, strings.NewReader(code+"\n"), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "a.vhdx") {
			t.Errorf("%s: %v", c, err)
		}
	}
}

func TestCommonDir(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{{[]string{`a.vhdx`}, ""}, {[]string{`VMs\a.vhdx`}, "VMs"}, {[]string{`VMs\a\1.vhdx`, `vms\b\2.vhdx`}, "VMs"}, {[]string{`x\1.vhdx`, `2.vhdx`}, ""}} {
		if got := commonDir(c.in); got != c.want {
			t.Errorf("%q: %q", c.in, got)
		}
	}
}

func decodeHex(s string) ([]byte, error) { return hex.DecodeString(s) }

const cpRec = "0a1b2c3d-0000-4000-8000-0000000000bb"

// recoveryDescription ist Büro 1, im Betrieb über einen Prüfpunkt gesichert.
func recoveryDescription() *hyperv.Description {
	d := testDescription()
	act := `D:\VMs\Büro\Virtual Hard Disks\a_2.avhdx`
	x := d.VM.Disks[0]
	x.Path, x.Chain = act, append([]hyperv.Image{{Path: act, Parent: x.Path}}, x.Chain...)
	d.Consistency = hyperv.ConsistencyCheckpoint
	d.Recovery = &hyperv.Recovery{ID: cpRec, Disks: []hyperv.Disk{x}, Files: []string{act, `D:\VMs\Büro\Snapshots\` + strings.ToUpper(cpRec) + `.vmcx`}}
	for _, f := range d.Recovery.Files {
		d.Places = append(d.Places, hyperv.Place{Path: f, Volume: volD, Rel: f[3:]})
	}
	return d
}

func TestVMRecovery(t *testing.T) {
	var calls []scriptInput
	runScript = func(_ context.Context, in scriptInput, out any, _ io.Writer) ([]string, error) {
		calls = append(calls, in)
		var v any = struct{}{}
		switch in.Action {
		case "check":
			v = hostCheck{Versions: []string{"12.0"}}
		case "import":
			v = importResult{ID: in.VM.ID, Name: in.VM.Name, Method: "import"}
		}
		b, _ := json.Marshal(v)
		return nil, json.Unmarshal(b, out)
	}
	needAdmin = func() error { return nil }
	defer func() { runScript, needAdmin = runVMScript, requireAdmin }()
	call := func(root, code string, args ...string) (string, error) {
		calls = nil
		var out bytes.Buffer
		err := run(append(args, "-repo", root), strings.NewReader(code+"\n\n"), &out, io.Discard)
		return out.String(), err
	}

	root, code, snap := setupVM(t, recoveryDescription(), "")
	to := filepath.Join(t.TempDir(), "vm")
	out, err := call(root, code, "vm", "-to", to, snap.String(), vmOne)
	if err != nil || strings.Contains(out, "Stromausfall") {
		t.Fatalf("%v\n%s", err, out)
	}
	hd := filepath.Join(to, "Virtual Hard Disks", "Büro", "Virtual Hard Disks")
	in := calls[1]
	if in.Rebuild || in.Recovery != cpRec || len(in.Disks) != 1 || in.Disks[0].Path != filepath.Join(hd, "a_1.avhdx") ||
		len(in.Active) != 1 || in.Active[0].Path != filepath.Join(hd, "a_2.avhdx") || len(in.Active[0].Chain) != 4 {
		t.Fatalf("%+v\n%+v", in.Disks, in.Active)
	}
	for _, p := range []string{filepath.Join(hd, "a_2.avhdx"), filepath.Join(to, "Snapshots", strings.ToUpper(cpRec)+".vmcx")} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}

	// Einzelne Dateien: aus dem Prüfpunkt, die aktive Festplatte bleibt weg.
	to = filepath.Join(t.TempDir(), "files")
	if _, err := call(root, code, "vm-files", "-to", to, snap.String(), vmOne); err != nil {
		t.Fatal(err)
	}
	if l := calls[0].Images; len(l) != 1 || filepath.Base(l[0]) != "a_1.avhdx" {
		t.Errorf("eingehängt %q", l)
	}
	filepath.WalkDir(to, func(p string, _ os.DirEntry, _ error) error {
		if filepath.Base(p) == "a_2.avhdx" {
			t.Error("aktive Festplatte kopiert")
		}
		return nil
	})

	// Fehlt etwas vom Prüfpunkt, geht nur der Neuaufbau.
	d := recoveryDescription()
	root, code, snap = setupVM(t, d, d.Recovery.Files[0])
	out, err = call(root, code, "vm", "-to", filepath.Join(t.TempDir(), "vm"), snap.String(), vmOne)
	if err != nil || !calls[1].Rebuild || !strings.Contains(out, "a_2.avhdx") {
		t.Fatalf("%v %+v\n%s", err, calls, out)
	}
	// vm-files braucht den Prüfpunkt nicht.
	if _, err := call(root, code, "vm-files", "-to", filepath.Join(t.TempDir(), "f"), snap.String(), vmOne); err != nil {
		t.Error(err)
	}
}
