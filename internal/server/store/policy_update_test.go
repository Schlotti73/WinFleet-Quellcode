package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Migration 021 baut die Tabelle der Ausnahmen neu: Alte Regeln behalten
// Nummer und Inhalt, die neue Art mit UpdateID ist danach erlaubt.
func TestExclusionMigrationKeepsRules(t *testing.T) {
	s := open(t)
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	// Zurück auf den Stand vor 021, mit der Tabelle aus 008.
	if _, err := s.w.ExecContext(ctx, `DROP TABLE exclusions;
		CREATE TABLE exclusions (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, scope_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL CHECK (kind IN ('package', 'kb')), target TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
			until INTEGER, created_at INTEGER NOT NULL, created_by TEXT NOT NULL);
		CREATE INDEX exclusions_scope ON exclusions (scope, scope_id);
		INSERT INTO exclusions VALUES (7, 'global', '', 'kb', 'KB5000001', 'exclude', 'Drucker', 1800000000000, 1790000000000, 'cli')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, list[20].sql); err != nil {
		t.Fatal(list[20].name, err)
	}
	rules, err := s.ExclusionRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].ID != 7 || rules[0].Target != "KB5000001" || rules[0].Reason != "Drucker" ||
		rules[0].Until.UnixMilli() != 1800000000000 || rules[0].CreatedBy != "cli" || rules[0].Label != "" {
		t.Fatalf("%+v %v", rules, err)
	}
	id, err := s.AddExclusion(ctx, cli, ExclusionRule{Scope: ScopeGlobal, Kind: protocol.ExclusionUpdate,
		Target: "11111111-2222-3333-4444-555555555555", Action: "exclude", Label: "Treiber X"}, t0)
	if err != nil || id != 8 {
		t.Fatal(id, err)
	}
	if rules, _ = s.ExclusionRules(ctx); len(rules) != 2 || rules[1].Label != "Treiber X" {
		t.Errorf("%+v", rules)
	}
}

// Einzeln ausgewählte Updates zählen nicht als regelmäßiger Durchgang (E19,
// E48), der Lauf ist aber als solcher erkennbar.
func TestChosenRunIsNoRegularPass(t *testing.T) {
	s := open(t)
	a, _ := enroll(t, s)
	done := func(p protocol.RunNowParams, fin time.Time) string {
		t.Helper()
		id := enqueue(t, s, a, protocol.CmdRunNow, p, fin.Add(-time.Minute))
		b, _ := json.Marshal(protocol.RunData{WU: &protocol.PartResult{Status: protocol.PartDone}})
		if err := s.SaveResult(ctx, a, protocol.Result{CommandID: id, Status: protocol.AckDone, StartedAt: fin, FinishedAt: fin, Data: b}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	regular := t0.Add(time.Hour)
	done(protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU}}, regular)
	chosen := done(protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWU}, Updates: []string{"11111111-2222-3333-4444-555555555555"}}, regular.Add(time.Hour))
	st, err := s.Stats(ctx)
	if err != nil || !st[a].LastWUSuccess.Equal(regular) {
		t.Errorf("letzter Durchgang %v %v", st[a].LastWUSuccess, err)
	}
	list, err := s.ListRuns(ctx, a, 5)
	if err != nil || len(list) != 2 || list[0].ID != chosen || !list[0].Chosen || list[1].Chosen {
		t.Errorf("%+v %v", list, err)
	}
}
