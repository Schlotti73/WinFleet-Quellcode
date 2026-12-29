package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestGroups(t *testing.T) {
	s := open(t)
	a1, _ := enroll(t, s)
	a2, _ := enroll(t, s)
	g, err := s.CreateGroup(ctx, cli, "  Empfang   vorne ", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGroup(ctx, cli, "EMPFANG vorne", t0); !errors.Is(err, ErrGroupTaken) {
		t.Errorf("doppelter Name: %v", err)
	}
	if _, err := s.CreateGroup(ctx, cli, "a\x01b", t0); err == nil {
		t.Error("Steuerzeichen angenommen")
	}
	n, err := s.SetAgentGroup(ctx, cli, []string{a1, a2, "gibtsnicht"}, g, t0)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if n, _ := s.SetAgentGroup(ctx, cli, []string{a1}, g, t0); n != 0 {
		t.Error("unveränderte Zuordnung gezählt")
	}
	if _, err := s.SetAgentGroup(ctx, cli, []string{a1}, 999, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbekannte Gruppe: %v", err)
	}
	list, _ := s.ListGroups(ctx)
	if len(list) != 1 || list[0].Name != "Empfang vorne" || list[0].Members != 2 {
		t.Fatalf("%+v", list)
	}
	ag, _ := s.GetAgent(ctx, a1)
	if ag.GroupID != g {
		t.Errorf("Gruppe am Agent: %d", ag.GroupID)
	}
	if n, err := s.DeleteGroup(ctx, cli, g, t0); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	ag, _ = s.GetAgent(ctx, a1)
	if ag.GroupID != 0 {
		t.Error("PC nach dem Löschen noch in der Gruppe")
	}
	audit, _ := s.Audit(ctx, 20)
	got := map[string]int{}
	for _, e := range audit {
		got[e.Action]++
	}
	if got["group.create"] != 1 || got["agent.group"] != 2 || got["group.delete"] != 1 {
		t.Errorf("Audit %v", got)
	}
}

func TestStats(t *testing.T) {
	s := open(t)
	a1, _ := enroll(t, s)
	inv := protocol.Inventory{CollectedAt: t0, Packages: []protocol.InventoryPackage{
		{ID: "7zip.7zip", Source: "winget", InstalledVersion: "1", UpdateAvailable: true, InstallerType: "msi"},
		{ID: "Microsoft.AppInstaller", Source: "winget", InstalledVersion: "1", UpdateAvailable: true, InstallerType: "msix"},
		{ID: "Git.Git", Source: "winget", InstalledVersion: "1"},
		{ID: "ARP\\x", InstalledVersion: "1", UpdateAvailable: true},
	}}
	if _, err := s.SaveInventory(ctx, a1, inv); err != nil {
		t.Fatal(err)
	}
	for i, at := range []time.Time{t0, t0.Add(time.Hour)} {
		c, err := protocol.NewCommand(protocol.NewID(), protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}}, at, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.EnqueueJob(ctx, cli, a1, c, at); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			defer func(id string) {
				st, _ := s.Stats(ctx)
				if st[a1].LastRun.Command.ID != id {
					t.Errorf("letzter Lauf %+v", st[a1].LastRun)
				}
			}(c.ID)
		}
	}
	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st[a1].Updates != 1 || st[a1].NotUpdatable != 1 || st[a1].LastRun.Status != "pending" {
		t.Errorf("%+v", st[a1])
	}
}

func TestListAndWithdrawTokens(t *testing.T) {
	s := open(t)
	enroll(t, s)
	_, _, err := s.CreateEnrollmentToken(ctx, cli, "BUERO-07", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.ListEnrollmentTokens(ctx, 10)
	if err != nil || len(list) != 2 || list[0].Note != "BUERO-07" || list[1].AgentID == "" || list[1].UsedAt.IsZero() {
		t.Fatalf("%+v %v", list, err)
	}
	if err := s.WithdrawToken(ctx, cli, list[1].ID, t0); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("benutztes Token zurückgezogen: %v", err)
	}
	if err := s.WithdrawToken(ctx, cli, list[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListEnrollmentTokens(ctx, 10)
	if list[0].ExpiresAt.After(t0) {
		t.Error("Token nicht abgelaufen")
	}
}

func TestUpdateExclusion(t *testing.T) {
	s := open(t)
	a1, _ := enroll(t, s)
	id, err := s.AddExclusion(ctx, cli, ExclusionRule{Scope: ScopeGlobal, Kind: protocol.ExclusionPackage, Target: "Mozilla.Firefox", Action: "exclude", Reason: "alt"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	until := t0.Add(48 * time.Hour)
	upd := ExclusionRule{Scope: ScopePC, ScopeID: a1, Kind: protocol.ExclusionPackage, Target: "Mozilla.Firefox", Action: "allow", Reason: "neu", Until: until}
	if err := s.UpdateExclusion(ctx, cli, id, upd, t0); err != nil {
		t.Fatal(err)
	}
	rules, _ := s.ExclusionRules(ctx)
	if len(rules) != 1 {
		t.Fatalf("%d Regeln", len(rules))
	}
	r := rules[0]
	if r.ID != id || r.Scope != ScopePC || r.ScopeID != a1 || r.Action != "allow" || r.Reason != "neu" || !r.Until.Equal(until) || r.CreatedBy != cli.User {
		t.Errorf("%+v", r)
	}
	log, _ := s.Audit(ctx, 1)
	if len(log) != 1 || log[0].Action != "exclusion.update" || !strings.Contains(log[0].Detail, "exclude package Mozilla.Firefox global: alt → allow package Mozilla.Firefox pc:"+a1) {
		t.Errorf("Audit: %+v", log)
	}
	// Unverändert: kein weiterer Eintrag.
	if err := s.UpdateExclusion(ctx, cli, id, upd, t0); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.Audit(ctx, 100); countAction(all, "exclusion.update") != 1 {
		t.Error("unveränderte Regel protokolliert")
	}
	if err := s.UpdateExclusion(ctx, cli, 999, upd, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbekannte Regel: %v", err)
	}
	upd.ScopeID = "gibtsnicht"
	if err := s.UpdateExclusion(ctx, cli, id, upd, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbekannter PC: %v", err)
	}
	upd.Scope, upd.ScopeID = ScopeGlobal, "x"
	if err := s.UpdateExclusion(ctx, cli, id, upd, t0); err == nil {
		t.Error("ungültiger Bereich angenommen")
	}
	upd.ScopeID, upd.Action = "", "run"
	if err := s.UpdateExclusion(ctx, cli, id, upd, t0); err == nil {
		t.Error("ungültige Aktion angenommen")
	}
}

func countAction(log []AuditEntry, action string) int {
	n := 0
	for _, e := range log {
		if e.Action == action {
			n++
		}
	}
	return n
}
