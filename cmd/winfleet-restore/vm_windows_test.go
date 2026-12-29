//go:build windows

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
)

// TestVMScript führt vm.ps1 in Windows PowerShell mit nachgebildeten
// Cmdlets aus.
func TestVMScript(t *testing.T) {
	const real = `Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\Hyper-V'`
	if strings.Count(vmScript, real) != 1 {
		t.Fatal("Pfad des Moduls nicht gefunden")
	}
	mod, _ := filepath.Abs(filepath.Join("testdata", "Hyper-V"))
	saved := vmScript
	vmScript = strings.Replace(saved, real, "'"+mod+"'", 1)
	defer func() { vmScript = saved }()

	run := func(mode string, change func(*scriptInput), out any) (log string, notes []string, err error) {
		t.Helper()
		dir := t.TempDir()
		lf := filepath.Join(t.TempDir(), "log.txt")
		t.Setenv("WF_LOG", lf)
		t.Setenv("WF_MODE", mode)
		t.Setenv("WF_DIR", dir)
		d := testDescription()
		hd := filepath.Join(dir, "Virtual Hard Disks")
		in := scriptInput{Action: "import", ID: vmOne, Dir: dir, VMCX: filepath.Join(dir, "x.vmcx"), VM: &d.VM,
			Disks: []scriptDisk{{Controller: "SCSI", Path: filepath.Join(hd, "b.avhdx"), Chain: []string{filepath.Join(hd, "b.avhdx"), filepath.Join(hd, "a.vhdx")}}}}
		if change != nil {
			change(&in)
		}
		var errb bytes.Buffer
		notes, err = runVMScript(context.Background(), in, out, &errb)
		b, _ := os.ReadFile(lf)
		log = strings.ReplaceAll(string(b), dir, "DIR")
		t.Logf("%s: %v %q\n%s%s", mode, err, notes, log, errb.String())
		return log, notes, err
	}
	has := func(what, s string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: fehlt %q", what, w)
			}
		}
	}

	var h hostCheck
	if _, _, err := run("exists", func(in *scriptInput) { in.Action, in.Thumbprints = "check", []string{"AB"} }, &h); err != nil {
		t.Fatal(err)
	}
	if !h.Exists || h.Default != "12.0" || len(h.Versions) != 2 || h.Processor == "" || len(h.Missing) != 1 {
		t.Fatalf("%+v", h)
	}

	var r importResult
	log, notes, err := run("", nil, &r)
	if err != nil || r.Method != "import" || r.ID != vmOne || r.Name != "Büro 1" || len(r.Disks) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	has("Import", log, `Set-VHD DIR\Virtual Hard Disks\b.avhdx DIR\Virtual Hard Disks\a.vhdx`, `Compare-VM DIR\x.vmcx True`, "Remove-VMSavedState",
		`Set-Disk 0 DIR\Virtual Hard Disks\b.avhdx`, "Remove-Disk 1", "Disconnect", "Import-VM")
	has("Hinweise", strings.Join(notes, "|"), "ohne Netz", "Disk 3")

	log, notes, err = run("switch", func(in *scriptInput) { in.KeepState = true }, &r)
	if err != nil || !r.Saved || strings.Contains(log, "Remove-VMSavedState") {
		t.Fatalf("%+v %v", r, err)
	}
	has("Switch", log, "Connect Extern")
	has("Hinweise", strings.Join(notes, "|"), "nicht beide zugleich")

	// Hyper-V lehnt ab: Neuaufbau.
	log, notes, err = run("reject", nil, &r)
	if err != nil || r.Method != "rebuild" || r.ID == vmOne || len(r.Disks) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	has("Neuaufbau", log, `New-VM Büro 1 2 2147483648 DIR 12.0`, "Memory True 1073741824 4294967296", "Add-SCSI", `Add-Disk SCSI 0 0 DIR\Virtual Hard Disks\b.avhdx`, "Add-DVD 1 0",
		"Add-Adapter Netzwerkkarte 00155D010203", "Vlan 12", "Firmware On MicrosoftWindows", `Firmware   DIR\Virtual Hard Disks\b.avhdx`, "KeyProtector", "TPM", "Set-VM Nothing 0 Save Production Notiz")
	has("Hinweise", strings.Join(notes, "|"), "Konfiguration unlesbar", "BitLocker", "Prüfpunkte")

	// Mit Prüfpunkt der Sicherung: importieren mit der aktiven Festplatte,
	// dann anwenden, löschen und auf das Zusammenführen warten.
	withRecovery := func(in *scriptInput) {
		hd := filepath.Join(in.Dir, "Virtual Hard Disks")
		act := filepath.Join(hd, "c.avhdx")
		in.Recovery = cpRec
		in.Active = []scriptDisk{{Controller: "SCSI", Path: act, Chain: append([]string{act}, in.Disks[0].Chain...)}}
	}
	log, notes, err = run("switch", withRecovery, &r)
	if err != nil || r.Method != "import" || len(r.Disks) != 1 || !strings.HasSuffix(r.Disks[0], "b.avhdx") {
		t.Fatalf("%+v %v", r, err)
	}
	has("Prüfpunkt", log, `Set-VHD DIR\Virtual Hard Disks\c.avhdx DIR\Virtual Hard Disks\b.avhdx`, `Set-Disk 0 DIR\Virtual Hard Disks\c.avhdx`)
	if i := strings.Index(log, "Import-VM"); i < 0 || !strings.Contains(log[i:], "ApplySnapshot Snapshot=snap:"+cpRec+"\nDestroySnapshot AffectedSnapshot=snap:"+cpRec+"\nConnect Extern") {
		t.Errorf("Reihenfolge\n%s", log)
	}
	// Ohne den Prüfpunkt des Laufs läuft keine VM an und nichts wird entfernt.
	log, _, err = run("norecovery", withRecovery, &r)
	if err == nil || !strings.Contains(err.Error(), "ließ sich nicht anwenden") || strings.Contains(log, "Remove-VM\n") || strings.Contains(log, "New-VM") {
		t.Fatalf("%v\n%s", err, log)
	}
	// Neuaufbau: die Festplatten aus der Beschreibung, kein Prüfpunkt.
	log, _, err = run("reject", withRecovery, &r)
	if err != nil || r.Method != "rebuild" || strings.Contains(log, "ApplySnapshot") {
		t.Fatalf("%+v %v", r, err)
	}
	has("Neuaufbau", log, `Add-Disk SCSI 0 0 DIR\Virtual Hard Disks\b.avhdx`)

	// Generation 1 ohne alles.
	if log, _, err = run("reject", func(in *scriptInput) {
		in.Rebuild = true
		in.VM = &hyperv.VM{ID: vmOne, Name: "alt", Generation: 1, Version: "5.0", Processors: 1}
		in.Disks = nil
	}, &r); err != nil || strings.Contains(log, "Firmware") || !strings.Contains(log, `New-VM alt 1 0 DIR `) {
		t.Fatalf("%v\n%s", err, log)
	}
}
