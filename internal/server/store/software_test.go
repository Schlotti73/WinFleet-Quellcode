package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestPackageAlerts(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	job := enqueue(t, s, a, protocol.CmdWingetReinstall, protocol.PackageParams{ID: "Igor.Seven"}, t0)
	var listed int
	s.r.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE package_id = 'Igor.Seven'`).Scan(&listed)
	if listed != 1 {
		t.Fatal("package_id nicht gespeichert")
	}
	data, _ := json.Marshal(protocol.UpgradeData{Package: protocol.PackageResult{ID: "Igor.Seven", Name: "Seven", Outcome: protocol.OutcomeMissingAfterFailure,
		Step: protocol.StepRestore, Detail: "Das Programm fehlt."}})
	res := protocol.Result{CommandID: job, Status: protocol.AckFailed, Error: protocol.OutcomeMissingAfterFailure, StartedAt: t0, FinishedAt: t0.Add(time.Minute), Data: data}
	if err := s.SaveResult(ctx, a, res); err != nil {
		t.Fatal(err)
	}
	s.SaveResult(ctx, a, res) // nachgeliefert: kein zweiter Hinweis

	// Ein Lauf, in dem Uninstall-Install unterbrochen wurde.
	run := enqueue(t, s, a, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, t0)
	rd, _ := json.Marshal(protocol.RunData{Winget: &protocol.PartResult{Status: "failed", Packages: []protocol.PackageResult{
		{ID: "Other.Tool", Outcome: protocol.OutcomeUnclear, Error: protocol.ErrCodeInterrupted, Step: protocol.StepInstall},
		{ID: "Fine.Tool", Outcome: protocol.OutcomeUpgraded}}}})
	s.SaveResult(ctx, a, protocol.Result{CommandID: run, Status: protocol.AckFailed, StartedAt: t0, FinishedAt: t0.Add(2 * time.Minute), Data: rd})

	alerts, err := s.OpenAlerts(ctx)
	if err != nil || len(alerts) != 2 {
		t.Fatalf("%+v %v", alerts, err)
	}
	st, _ := s.Stats(ctx)
	if len(st[a].Alerts) != 2 {
		t.Errorf("Stats ohne Hinweise: %+v", st[a])
	}

	// Ein älteres Inventar erledigt nichts, ein neueres mit dem Paket schon.
	inv := protocol.Inventory{CollectedAt: t0.Add(30 * time.Second), Packages: []protocol.InventoryPackage{{ID: "igor.seven", Source: "winget"}}}
	s.SaveInventory(ctx, a, inv)
	if alerts, _ = s.OpenAlerts(ctx); len(alerts) != 2 {
		t.Errorf("älteres Inventar hat erledigt: %d", len(alerts))
	}
	inv.CollectedAt = t0.Add(10 * time.Minute)
	s.SaveInventory(ctx, a, inv)
	alerts, _ = s.OpenAlerts(ctx)
	if len(alerts) != 1 || alerts[0].PackageID != "Other.Tool" || alerts[0].Kind != AlertInterrupted {
		t.Fatalf("nach Inventar: %+v", alerts)
	}
	if err := s.ResolveAlert(ctx, cli, alerts[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveAlert(ctx, cli, alerts[0].ID, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("zweimal erledigt: %v", err)
	}
	if alerts, _ = s.OpenAlerts(ctx); len(alerts) != 0 {
		t.Errorf("offen: %+v", alerts)
	}
}

func TestPackageFlags(t *testing.T) {
	s := open(t)
	if err := s.SetReinstallAuto(ctx, cli, "a;b", true, "", t0); err == nil {
		t.Error("ungültige ID angenommen")
	}
	s.SetReinstallAuto(ctx, cli, "Igor.Seven", true, "Installer hängt oft", t0)
	s.SetReinstallAuto(ctx, cli, "Other.Tool", true, "", t0)
	s.SetReinstallAuto(ctx, cli, "Other.Tool", false, "", t0)
	ids, err := s.ReinstallAutoIDs(ctx)
	if err != nil || len(ids) != 1 || ids[0] != "Igor.Seven" {
		t.Errorf("%v %v", ids, err)
	}
	flags, _ := s.PackageFlags(ctx)
	if len(flags) != 2 || flags[0].Note != "Installer hängt oft" {
		t.Errorf("%+v", flags)
	}
}

func TestExpireAndCancelJobs(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdWingetInstall, protocol.PackageParams{ID: "Igor.Seven"}, t0, 7*24*time.Hour)
	if err := s.EnqueueJob(ctx, cli, a, c, t0); err != nil {
		t.Fatal(err)
	}
	other := enqueue(t, s, a, protocol.CmdWingetUninstall, protocol.PackageParams{ID: "Other.Tool"}, t0)
	if open, _ := s.OpenPackageJob(ctx, a, protocol.CmdWingetInstall, "igor.seven", t0); !open {
		t.Error("offener Auftrag nicht erkannt")
	}
	if n, _ := s.ExpireJobs(ctx, t0.Add(2*time.Hour)); n != 1 {
		t.Errorf("%d verfallen, erwartet 1 (der kurze)", n)
	}
	j, _ := s.GetJob(ctx, other)
	if j.Status != "expired" {
		t.Errorf("Status %s", j.Status)
	}
	if err := s.CancelJob(ctx, cli, other, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("verfallenen Auftrag abgebrochen: %v", err)
	}
	if err := s.CancelJob(ctx, cli, c.ID, t0); err != nil {
		t.Fatal(err)
	}
	if cmds, _ := s.NextCommands(ctx, a, 10, t0.Add(3*time.Hour)); len(cmds) != 0 {
		t.Errorf("abgebrochener Auftrag zugestellt: %+v", cmds)
	}
	jobs, err := s.SoftwareJobs(ctx, "IGOR.SEVEN", 10)
	if err != nil || len(jobs) != 1 || jobs[0].Status != "cancelled" || jobs[0].Hostname != "PC-01" {
		t.Errorf("%+v %v", jobs, err)
	}
	inv := protocol.Inventory{CollectedAt: t0, Packages: []protocol.InventoryPackage{{ID: "Igor.Seven", Name: "Seven", Source: "winget", UpdateAvailable: true},
		{ID: "ARP\\X", Name: "fremd"}}}
	s.SaveInventory(ctx, a, inv)
	sum, _ := s.PackageSummaries(ctx, "sev", 10)
	if len(sum) != 1 || sum[0].PCs != 1 || sum[0].Updates != 1 {
		t.Errorf("%+v", sum)
	}
	if sum, _ = s.PackageSummaries(ctx, "100%_", 10); len(sum) != 0 {
		t.Errorf("Platzhalter nicht maskiert: %+v", sum)
	}
	inst, _ := s.PackageInstalls(ctx, "igor.SEVEN")
	if len(inst) != 1 || inst[0].Hostname != "PC-01" {
		t.Errorf("%+v", inst)
	}
}

// E39, E40: Größe, Herkunft, Messzeit und Entfernbarkeit bleiben erhalten.
func TestInventorySizeRoundTrip(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	at := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	want := []protocol.InventoryPackage{
		{ID: "A", Name: "A", Size: 5e9, SizeFrom: protocol.SizeMeasured, MeasuredAt: at, Removal: protocol.RemovalOK},
		{ID: "B", Name: "B"},
	}
	if _, err := s.SaveInventory(ctx, a, protocol.Inventory{CollectedAt: at, Packages: want}); err != nil {
		t.Fatal(err)
	}
	inv, err := s.Inventory(ctx, a)
	if err != nil || len(inv.Packages) != 2 || !inv.Packages[0].MeasuredAt.Equal(at) || !inv.Packages[1].MeasuredAt.IsZero() {
		t.Fatalf("%+v %v", inv, err)
	}
	inv.Packages[0].MeasuredAt = at
	if inv.Packages[0] != want[0] || inv.Packages[1] != want[1] {
		t.Errorf("%+v", inv.Packages)
	}
}
