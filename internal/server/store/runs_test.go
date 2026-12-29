package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func enqueue(t *testing.T, s *Store, agentID string, name protocol.Name, params any, at time.Time) string {
	t.Helper()
	c, err := protocol.NewCommand(protocol.NewID(), name, params, at, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueJob(ctx, Actor{User: "d.admin"}, agentID, c, at); err != nil {
		t.Fatal(err)
	}
	return c.ID
}

func TestRunsFromResults(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	g, _ := s.CreateGroup(ctx, cli, "Empfang", t0)
	s.SetAgentGroup(ctx, cli, []string{a}, g, t0)

	run := enqueue(t, s, a, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, t0)
	data, _ := json.Marshal(protocol.RunData{Winget: &protocol.PartResult{Status: "failed", Error: "package_failed", Detail: "2 Pakete",
		Packages: []protocol.PackageResult{
			{ID: "7zip.7zip", Name: "7-Zip", Outcome: "upgraded", FromVersion: "26.05", ToVersion: "26.06", Attempts: 1, Status: "Ok"},
			{ID: "Notepad++.Notepad++", Name: "Notepad++\x07", Outcome: "failed", Attempts: 3, Status: "DownloadError", HResult: -2147012889, Error: "download_error"},
		}}})
	res := protocol.Result{CommandID: run, Status: protocol.AckFailed, Error: "package_failed", Detail: "winget: 2 Pakete",
		StartedAt: t0, FinishedAt: t0.Add(4 * time.Minute), Data: data}
	if err := s.SaveResult(ctx, a, res); err != nil {
		t.Fatal(err)
	}
	// Nachgeliefert: kein zweiter Lauf.
	if err := s.SaveResult(ctx, a, res); err != nil {
		t.Fatal(err)
	}
	scan := enqueue(t, s, a, protocol.CmdInventoryScan, nil, t0)
	s.SaveResult(ctx, a, protocol.Result{CommandID: scan, Status: protocol.AckDone, StartedAt: t0, FinishedAt: t0})

	list, err := s.ListRuns(ctx, "", 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v %v", list, err)
	}
	if list[0].Counts["upgraded"] != 1 || list[0].Counts["failed"] != 1 || list[0].Group != "Empfang" || list[0].CreatedBy != "d.admin" {
		t.Errorf("Liste: %+v", list[0])
	}
	r, items, err := s.GetRun(ctx, run)
	if err != nil || len(items) != 2 {
		t.Fatal(r, items, err)
	}
	if r.Status != "failed" || r.Parts["winget"].Error != "package_failed" || r.Hostname != "PC-01" || !r.FinishedAt.Equal(t0.Add(4*time.Minute)) {
		t.Errorf("Lauf: %+v", r)
	}
	if items[1].Name != "Notepad++" || items[1].HResult != -2147012889 || items[1].Part != "winget" {
		t.Errorf("Paket: %+v", items[1])
	}
	if err := s.SetRunTimeline(ctx, run, []protocol.Progress{{CommandID: run, Seq: 1, Kind: "inventory", At: t0}}); err != nil {
		t.Fatal(err)
	}
	if r, _, _ := s.GetRun(ctx, run); len(r.Timeline) != 1 {
		t.Errorf("Verlauf: %+v", r.Timeline)
	}
	if _, _, err := s.GetRun(ctx, scan); !errors.Is(err, ErrNotFound) {
		t.Error("Inventarauftrag als Lauf")
	}

	// Nach 90 Tagen sind Lauf und Aufträge weg, das Audit-Log bleibt.
	before, _ := s.Audit(ctx, 1000)
	runs, jobs, err := s.PurgeRuns(ctx, t0.Add(RunRetention+time.Hour))
	if err != nil || runs != 1 || jobs != 2 {
		t.Fatalf("Löschen: %d %d %v", runs, jobs, err)
	}
	var n int
	s.r.QueryRow(`SELECT count(*) FROM run_items`).Scan(&n)
	if n != 0 {
		t.Errorf("%d Pakete übrig", n)
	}
	if after, _ := s.Audit(ctx, 1000); len(after) != len(before) {
		t.Error("Audit-Log verändert")
	}
}

func TestBackfillRuns(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	run := enqueue(t, s, a, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, t0)
	if err := s.SaveResult(ctx, a, protocol.Result{CommandID: run, Status: protocol.AckDone, StartedAt: t0, FinishedAt: t0, Data: json.RawMessage(`kaputt`)}); err != nil {
		t.Fatal(err)
	}
	// So, als wäre das Ergebnis vor Migration 007 gespeichert worden.
	s.w.Exec(`DELETE FROM runs`)
	n, err := s.BackfillRuns(ctx)
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if r, items, err := s.GetRun(ctx, run); err != nil || r.Status != "done" || len(items) != 0 {
		t.Errorf("%+v %v %v", r, items, err)
	}
	if n, _ := s.BackfillRuns(ctx); n != 0 {
		t.Error("zweimal nachgetragen")
	}
}

// E19: Zählt nur ein Teil Windows Update mit done (run.now) oder ein
// wu.install mit done; der jüngste gewinnt.
func TestLastWUSuccess(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	save := func(name protocol.Name, params any, status protocol.AckStatus, data any, fin time.Time) {
		t.Helper()
		id := enqueue(t, s, a, name, params, fin.Add(-time.Hour))
		b, _ := json.Marshal(data)
		if err := s.SaveResult(ctx, a, protocol.Result{CommandID: id, Status: status, StartedAt: fin.Add(-time.Minute), FinishedAt: fin, Data: b}); err != nil {
			t.Fatal(err)
		}
	}
	wuRun := protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget, protocol.PartWU}}
	last := func() time.Time {
		t.Helper()
		st, err := s.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st[a].LastWUSuccess
	}
	if !last().IsZero() {
		t.Fatal("ohne Lauf gesetzt")
	}

	// Lauf ohne Teil wu und Lauf mit fehlgeschlagenem Teil wu zählen nicht.
	save(protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, protocol.AckDone,
		protocol.RunData{Winget: &protocol.PartResult{Status: "done"}}, t0.Add(time.Hour))
	save(protocol.CmdRunNow, wuRun, protocol.AckFailed,
		protocol.RunData{Winget: &protocol.PartResult{Status: "done"}, WU: &protocol.PartResult{Status: "failed", Error: "search_failed"}}, t0.Add(2*time.Hour))
	if got := last(); !got.IsZero() {
		t.Fatalf("ohne erfolgreichen Teil wu: %v", got)
	}

	// Teil wu done, auch wenn winget im selben Lauf scheitert.
	save(protocol.CmdRunNow, wuRun, protocol.AckFailed,
		protocol.RunData{Winget: &protocol.PartResult{Status: "failed", Error: "package_failed"}, WU: &protocol.PartResult{Status: "done"}}, t0.Add(3*time.Hour))
	if got := last(); !got.Equal(t0.Add(3 * time.Hour)) {
		t.Fatalf("nach Lauf: %v", got)
	}

	// wu.install: done zählt, failed nicht.
	save(protocol.CmdWUInstall, protocol.WUInstallParams{}, protocol.AckFailed, protocol.PartResult{Status: "failed"}, t0.Add(5*time.Hour))
	if got := last(); !got.Equal(t0.Add(3 * time.Hour)) {
		t.Fatalf("nach gescheitertem wu.install: %v", got)
	}
	save(protocol.CmdWUInstall, protocol.WUInstallParams{}, protocol.AckDone, protocol.PartResult{Status: "done"}, t0.Add(4*time.Hour))
	if got := last(); !got.Equal(t0.Add(4 * time.Hour)) {
		t.Fatalf("nach wu.install: %v", got)
	}
}
