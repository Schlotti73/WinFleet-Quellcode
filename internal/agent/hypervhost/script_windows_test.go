//go:build windows

package hypervhost

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

// scriptRunner führt das echte hyperv.ps1 mit nachgebildetem Hyper-V-Modul aus.
type scriptRunner struct {
	t    *testing.T
	pwsh string
	vms  string
}

func (r scriptRunner) Run(ctx context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	dir := r.t.TempDir()
	mod, _ := filepath.Abs(filepath.Join("testdata", "Hyper-V"))
	b, err := os.ReadFile(filepath.Join("..", "ps", script))
	if err != nil {
		r.t.Fatal(err)
	}
	const real = `Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\Hyper-V'`
	if strings.Count(string(b), real) != 1 {
		r.t.Fatal("Pfad des Moduls nicht gefunden")
	}
	os.WriteFile(filepath.Join(dir, script), []byte(strings.Replace(string(b), real, "'"+mod+"'", 1)), 0o600)
	os.Mkdir(filepath.Join(dir, "lib"), 0o700)
	lib, _ := os.ReadFile(filepath.Join("..", "ps", "lib", "Common.ps1"))
	os.WriteFile(filepath.Join(dir, "lib", "Common.ps1"), lib, 0o600)
	fake, err := os.ReadFile(filepath.Join("testdata", "Checkpoint.ps1"))
	if err != nil {
		r.t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "lib", "Checkpoint.ps1"), fake, 0o600)
	in, _ := json.Marshal(map[string]any{"module": "", "params": params})
	cmd := exec.CommandContext(ctx, r.pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(dir, script))
	cmd.Env = append(os.Environ(), "WF_VMS="+r.vms)
	cmd.Stdin = bytes.NewReader(in)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, err := cmd.Output()
	var res struct {
		OK   bool
		Data json.RawMessage
	}
	if json.Unmarshal(out, &res) != nil || !res.OK {
		r.t.Fatalf("%v: %s\n%s", err, out, errb.Bytes())
	}
	return runner.Result{Data: res.Data}, nil
}

func TestScript(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("kein pwsh")
	}
	root := t.TempDir()
	const one, snap = "0A1B2C3D-0000-4000-8000-000000000001", "0A1B2C3D-0000-4000-8000-0000000000AA"
	os.Mkdir(filepath.Join(root, "Virtual Machines"), 0o700)
	os.Mkdir(filepath.Join(root, "Snapshots"), 0o700)
	want := []string{filepath.Join(root, "a_1.avhdx"), filepath.Join(root, "a.vhdx")}
	for _, n := range []string{`Virtual Machines\` + one + ".vmcx", `Virtual Machines\` + one + ".vmgs", `Virtual Machines\` + one + ".vmrs", `Snapshots\` + snap + ".vmcx"} {
		os.WriteFile(filepath.Join(root, n), nil, 0o600)
		want = append(want, filepath.Join(root, n))
	}
	in, err := Read(context.Background(), scriptRunner{t, pwsh, root}, "")
	if err != nil {
		t.Fatal(err)
	}
	if in.Host.Version != "12.0" || in.Host.Name == "" || in.Host.Processor == "" || len(in.VMs) != 2 || !in.NeedsGuardian {
		t.Fatalf("%+v", in)
	}
	if len(in.Errors) != 1 || in.Errors[0] != "kaputt: nicht lesbar" {
		t.Fatalf("Fehler %q", in.Errors)
	}
	v := in.VMs[0]
	if strings.Join(v.Files, "|") != strings.Join(want, "|") {
		t.Errorf("Dateien\n%q\n%q", v.Files, want)
	}
	if v.Name != "Büro 1" || v.State != "running" || !v.TPM || !v.SecureBoot || !v.GuestBackup || !v.NestedVirt || v.Processors != 4 || v.Memory.Maximum != 1<<40 {
		t.Errorf("%+v", v)
	}
	if len(v.Disks) != 2 || len(v.Disks[0].Chain) != 2 || v.Disks[0].Chain[1].Size != 60<<30 || !v.Disks[1].PassThrough || v.Disks[1].Location != 2 {
		t.Errorf("Festplatten %+v", v.Disks)
	}
	if len(v.DVDs) != 1 || len(v.Adapters) != 1 || v.Adapters[0].VLAN != 12 || !v.Adapters[0].Spoofing || v.Adapters[0].Switch != "Default Switch" {
		t.Errorf("%+v %+v", v.DVDs, v.Adapters)
	}
	if len(v.Checkpoints) != 1 || v.Checkpoints[0].Name != "vor Update" || len(v.Checkpoints[0].Disks) != 1 || len(v.Devices) != 1 {
		t.Errorf("%+v %q", v.Checkpoints, v.Devices)
	}
	if e := in.VMs[1]; e.Name != "leer" || e.TPM || e.GuestBackup || len(e.Files) != 0 {
		t.Errorf("%+v", e)
	}
}

// TestScriptCheckpoint: anlegen, beschreiben, löschen über das echte
// hyperv.ps1; Prüfpunkte kommen aus testdata/Checkpoint.ps1.
func TestScriptCheckpoint(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("kein pwsh")
	}
	const one, two, rec = "0a1b2c3d-0000-4000-8000-000000000001", "0a1b2c3d-0000-4000-8000-000000000002", "0a1b2c3d-0000-4000-8000-0000000000bb"
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "Snapshots"), 0o700)
	conf := filepath.Join(root, "Snapshots", strings.ToUpper(rec)+".vmcx")
	os.WriteFile(conf, nil, 0o600)
	r := scriptRunner{t, pwsh, root}
	m, err := Create(context.Background(), r, []string{one, two})
	if err != nil {
		t.Fatal(err)
	}
	if m[two].ID != "" || m[two].Error != "Gast antwortet nicht" || !m[two].Unsure || m[one].ID != rec || m[one].VM == nil {
		t.Fatalf("%+v", m)
	}
	v := m[one].VM
	if len(v.Checkpoints) != 2 {
		t.Fatalf("Prüfpunkte %+v", v.Checkpoints)
	}
	x, err := v.SplitRecovery(rec)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Join(root, "a_1.avhdx"), conf}; strings.Join(x.Files, "|") != strings.Join(want, "|") {
		t.Errorf("Dateien des Prüfpunkts %q", x.Files)
	}
	if v.Disks[0].Path != filepath.Join(root, "a.vhdx") || !v.Disks[1].PassThrough || len(v.Checkpoints) != 1 {
		t.Errorf("%+v %+v", v.Disks, v.Checkpoints)
	}

	now := time.Now()
	left, err := Remove(context.Background(), r, []Checkpoint{{VM: one, ID: rec}, {VM: two, From: now, To: now.Add(time.Hour)}}, now)
	if err == nil || !strings.Contains(err.Error(), "belegt") || len(left) != 1 || left[0].VM != two {
		t.Fatalf("%+v %v", left, err)
	}
}

// TestCheckpointLib führt lib/Checkpoint.ps1 mit nachgebildetem WMI aus.
func TestCheckpointLib(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("kein pwsh")
	}
	lib, _ := filepath.Abs(filepath.Join("..", "ps", "lib", "Checkpoint.ps1"))
	out, err := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join("testdata", "Test-CheckpointLib.ps1"), "-Lib", lib).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("%v\n%s", err, out)
	}
}
