//go:build windows

package api_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/backupsvc"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TestBackupServiceEndToEnd: Der Dienst des Agents sichert über den echten
// Upload-Weg, einmal vollständig und einmal mit Abbruch auf Akku; beide
// Berichte liegen danach beim Lauf.
func TestBackupServiceEndToEnd(t *testing.T) {
	e := newBackupEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, pc := e.pcClient(true)
	pol, err := c.BackupPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "brief.txt"), randomBytes(3<<20, 9), 0o644); err != nil {
		t.Fatal(err)
	}
	var battery, unplug atomic.Bool
	vol := vss.Volume{GUID: "11111111-2222-3333-4444-555555555555", Label: "T:", Paths: []string{`T:\`}, FS: "NTFS"}
	s := &backupsvc.Service{
		Client: c, PC: pc, State: t.TempDir(), FS: backupjob.WinFS{}, SystemDrive: 'C',
		Policy:      func() (protocol.BackupPolicy, bool) { return pol, true },
		ListVolumes: func() ([]vss.Volume, error) { return []vss.Volume{vol}, nil },
		Snapshot: func(context.Context, []vss.Volume, vss.Options) (*vss.Set, error) {
			if unplug.Load() {
				battery.Store(true) // Netzteil fehlt nach dem Beginn
			}
			return vss.NewSet("set", time.Now(), []vss.Snapshot{{Volume: vol, Device: `\\?\` + root}}, nil, func(bool) error { return nil }), nil
		},
		OnBattery: func() (bool, error) { return battery.Load(), nil },
		Every:     20 * time.Millisecond, CondEvery: -1,
	}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	go s.Run(ctx)
	agent := pc.String()
	wait := func(n int) []store.BackupRun {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			runs, err := e.store.BackupRuns(ctx, agent, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) >= n && runs[0].Status != store.BackupRunning && !s.Busy() {
				return runs
			}
			if time.Now().After(deadline) {
				t.Fatalf("Läufe: %+v", runs)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	cmd := protocol.NewID()
	if _, err := s.Request(cmd); err != nil {
		t.Fatal(err)
	}
	runs := wait(1)
	if r := runs[0]; r.Status != store.BackupDone || r.CommandID != cmd || r.Trigger != protocol.BackupTriggerNow || r.Files == 0 {
		t.Fatalf("erster Lauf: %+v", r)
	}
	var rep protocol.BackupReport
	raw, err := e.store.BackupRunReport(ctx, runs[0].ID)
	if err != nil || json.Unmarshal(raw, &rep) != nil || rep.Kind != protocol.BackupKindNow || rep.Saved.Files != 1 {
		t.Fatalf("Bericht %s: %v", raw, err)
	}

	// Zweiter Lauf: Das Netzteil fehlt nach dem Beginn.
	if err := os.WriteFile(filepath.Join(root, "neu.txt"), randomBytes(1<<20, 10), 0o644); err != nil {
		t.Fatal(err)
	}
	unplug.Store(true)
	if _, err := s.Request(protocol.NewID()); err != nil {
		t.Fatal(err)
	}
	runs = wait(2)
	if r := runs[0]; r.Status != store.BackupAborted || r.Reason != backupsvc.ReasonBattery {
		t.Fatalf("Lauf auf Akku: %+v", r)
	}
	raw, err = e.store.BackupRunReport(ctx, runs[0].ID)
	if err != nil || json.Unmarshal(raw, &rep) != nil || rep.Kind != protocol.BackupKindNow {
		t.Fatalf("Bericht des Abbruchs %s: %v", raw, err)
	}
}

// TestBackupMarkerEndToEnd: Eine Markierungsdatei wartet zuerst und der
// Ordner wird gesichert; nach der Bestätigung beim Server bekommt der Agent
// sie mit der Sicherungs-Policy und lässt den Ordner aus. Geänderter Inhalt
// wartet wieder.
func TestBackupMarkerEndToEnd(t *testing.T) {
	e := newBackupEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, pc := e.pcClient(true)
	root := t.TempDir()
	for name, data := range map[string]string{`Spiele\spiel.bin`: "spiel", `Spiele\.winfleet-nobackup`: "Spiele sind ersetzbar", `Daten\brief.txt`: "brief"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vol := vss.Volume{GUID: "11111111-2222-3333-4444-555555555555", Label: "T:", Paths: []string{`T:\`}, FS: "NTFS"}
	s := &backupsvc.Service{
		Client: c, PC: pc, State: t.TempDir(), FS: backupjob.WinFS{}, SystemDrive: 'C',
		Policy: func() (protocol.BackupPolicy, bool) {
			p, err := c.BackupPolicy(ctx)
			return p, err == nil
		},
		ListVolumes: func() ([]vss.Volume, error) { return []vss.Volume{vol}, nil },
		Snapshot: func(context.Context, []vss.Volume, vss.Options) (*vss.Set, error) {
			return vss.NewSet("set", time.Now(), []vss.Snapshot{{Volume: vol, Device: `\\?\` + root}}, nil, func(bool) error { return nil }), nil
		},
		Every: 20 * time.Millisecond, CondEvery: -1,
	}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	go s.Run(ctx)
	agent := pc.String()
	runOnce := func(n int) protocol.BackupReport {
		t.Helper()
		if _, err := s.Request(protocol.NewID()); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			runs, _ := e.store.BackupRuns(ctx, agent, 10)
			if len(runs) >= n && runs[0].Status != store.BackupRunning && !s.Busy() {
				if runs[0].Status != store.BackupDone {
					t.Fatalf("Lauf %+v", runs[0])
				}
				var rep protocol.BackupReport
				raw, _ := e.store.BackupRunReport(ctx, runs[0].ID)
				if err := json.Unmarshal(raw, &rep); err != nil {
					t.Fatal(err)
				}
				return rep
			}
			if time.Now().After(deadline) {
				t.Fatalf("Läufe: %+v", runs)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	rep := runOnce(1)
	if len(rep.Markers) != 1 || rep.Markers[0].State != protocol.MarkerPending || rep.Saved.Files != 3 {
		t.Fatalf("erster Lauf: %+v", rep)
	}
	ms, err := e.store.BackupMarkers(ctx, agent)
	if err != nil || len(ms) != 1 || ms[0].State != store.MarkerPending || ms[0].Marker.Path != `\Spiele` {
		t.Fatalf("gemeldet: %+v %v", ms, err)
	}
	if err := e.store.ConfirmBackupMarker(ctx, store.Actor{User: "test"}, agent, ms[0].Marker, time.Now()); err != nil {
		t.Fatal(err)
	}
	rep = runOnce(2)
	if len(rep.Markers) != 1 || rep.Markers[0].State != protocol.MarkerConfirmed || rep.Saved.Files != 1 {
		t.Fatalf("nach Bestätigung: %+v", rep)
	}
	// Geänderter Inhalt: wartet wieder, der Ordner wird gesichert.
	if err := os.WriteFile(filepath.Join(root, `Spiele\.winfleet-nobackup`), []byte("anders"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep = runOnce(3)
	if len(rep.Markers) < 1 || rep.Saved.Files != 3 {
		t.Fatalf("geändert: %+v", rep)
	}
}
