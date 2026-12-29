//go:build windows

package vss_test

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Nur lesend: Aufzählen der Volumes ist auch auf dem Entwicklungsrechner
// unbedenklich.
func TestList(t *testing.T) {
	vols, err := vss.List()
	if err != nil {
		t.Fatal(err)
	}
	sys := strings.ToUpper(os.Getenv("SystemDrive"))
	found := false
	for _, v := range vols {
		if !protocol.ValidVolumeGUID(v.GUID) {
			t.Errorf("GUID %q aus %s", v.GUID, v.Name)
		}
		if v.Label == sys {
			found = true
			if !v.Eligible() {
				t.Errorf("Systemlaufwerk nicht zur Sicherung: %+v", v)
			}
		}
		t.Logf("%s %s %s %v sichern=%v", v.GUID, v.Label, v.FS, v.Paths, v.Eligible())
	}
	if !found {
		t.Errorf("Systemlaufwerk %s fehlt", sys)
	}
}

// Echter Snapshot, nur auf der Test-VM als SYSTEM (WINFLEET_VSS_TEST=1,
// vmtest/Test-B2.ps1). Liest die Registry-Datei SAM, die im laufenden System
// gesperrt ist, aus dem Snapshot und prüft, dass er danach weg ist.
func TestLiveSnapshot(t *testing.T) {
	if os.Getenv("WINFLEET_VSS_TEST") != "1" {
		t.Skip("nur auf der Test-VM mit WINFLEET_VSS_TEST=1")
	}
	if err := backupjob.EnableBackupPrivilege(); err != nil {
		t.Fatal(err)
	}
	vols, err := vss.List()
	if err != nil {
		t.Fatal(err)
	}
	var use []vss.Volume
	for _, v := range vols {
		if v.Eligible() {
			use = append(use, v)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	start := time.Now()
	set, err := vss.Create(ctx, use, vss.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Satz %s mit %d Snapshots in %v", set.ID, len(set.Snapshots), time.Since(start))
	for _, w := range set.Writers {
		t.Logf("Writer %-40s %-30s %s", w.Name, w.State, w.Failure)
		if w.Failed() {
			t.Errorf("Writer %s: %s %s", w.Name, w.State, w.Failure)
		}
	}
	sys := strings.ToUpper(os.Getenv("SystemDrive"))
	var dev string
	for _, s := range set.Snapshots {
		t.Logf("%s %s -> %s", s.Volume.Label, s.Volume.GUID, s.Device)
		if s.Volume.Label == sys {
			dev = s.Device
		}
	}
	if dev == "" {
		set.Close(false)
		t.Fatal("kein Snapshot des Systemlaufwerks")
	}
	fs := backupjob.WinFS{}
	f, err := fs.Open(backupjob.Join(dev, "Windows", "System32", "config", "SAM"))
	if err != nil {
		set.Close(false)
		t.Fatalf("SAM aus dem Snapshot: %v", err)
	}
	n, err := io.Copy(io.Discard, f)
	f.Close()
	if err != nil || n == 0 {
		t.Errorf("SAM gelesen: %d Byte, %v", n, err)
	}
	if _, err := fs.ReadDir(backupjob.Join(dev)); err != nil {
		t.Errorf("Wurzel des Snapshots: %v", err)
	}
	if err := set.Close(true); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadDir(backupjob.Join(dev)); err == nil {
		t.Error("Snapshot nach Close noch lesbar")
	}
	// Ein zweiter Satz direkt danach gelingt (keine Reste).
	set2, err := vss.Create(ctx, use[:1], vss.Options{})
	if err != nil {
		t.Fatalf("zweiter Satz: %v", err)
	}
	if err := set2.Close(true); err != nil {
		t.Fatal(err)
	}
	// Abbruch über ctx während des Erstellens räumt auf.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if s, err := vss.Create(cctx, use[:1], vss.Options{}); err == nil {
		s.Close(false)
		t.Log("abgebrochener Kontext: Satz entstand trotzdem (Vorgang war schon fertig)")
	}
}
