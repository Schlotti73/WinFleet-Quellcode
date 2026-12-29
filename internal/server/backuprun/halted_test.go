package backuprun

import (
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TestHaltedRelease: Ein angehaltener Lauf wartet auf die Freigabe und
// meldet sich; danach beginnt der nächste Lauf ohne Höchstmenge, bis ein
// Stand kommt (I23).
func TestHaltedRelease(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	st, id := overdueStore(t, t0)
	svc := &Service{Store: st, MinLimit: 20e9}
	cli := store.Actor{User: "d.admin"}
	n := 0
	run := func(at time.Time, upload int64, status string) string {
		t.Helper()
		n++
		rid := strings.Repeat(string(rune('a'+n)), 32)
		if err := st.StartBackupRun(octx, store.BackupRun{ID: rid, AgentID: id, Trigger: "schedule", PolicyVersion: "v", StartedAt: at, LimitBytes: 20e9}); err != nil {
			t.Fatal(err)
		}
		if err := st.AddBackupUpload(octx, rid, 1, upload, upload); err != nil {
			t.Fatal(err)
		}
		var err error
		if status == store.BackupDone {
			err = st.FinishBackupRun(octx, rid, strings.Repeat("a", 32), strings.Repeat("b", 64), 1, upload, at.Add(time.Hour))
		} else {
			err = st.EndBackupRun(octx, rid, status, "run_limit", "", at.Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return rid
	}
	limit := func() int64 {
		t.Helper()
		l, err := svc.limitFor(octx, id)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	halted := func() []Halted {
		t.Helper()
		h, err := FindHalted(octx, st)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	run(t0, 1e9, store.BackupDone)
	if l := limit(); l != 20e9 {
		t.Fatalf("Höchstmenge nach dem ersten Stand: %d", l)
	}
	run(t0.Add(day), 20e9, store.BackupHalted)
	run(t0.Add(2*day), 1e9, store.BackupDone)
	if h := halted(); len(h) != 0 {
		t.Fatalf("angehalten vor einem Stand zählt nicht: %+v", h)
	}
	run(t0.Add(3*day), 20e9, store.BackupHalted)
	second := run(t0.Add(4*day), 20e9, store.BackupHalted)
	h := halted()
	if len(h) != 1 || h[0].RunID != second || h[0].Hostname != "PC-01" {
		t.Fatalf("wartend: %+v", h)
	}
	ps, err := HaltedProblems(octx, st)
	if err != nil || len(ps) != 1 || ps[0].Key != "backup.halted:"+id || strings.Contains(ps[0].Text, `\`) {
		t.Fatalf("Mail: %+v %v", ps, err)
	}
	if l := limit(); l != 20e9 {
		t.Fatalf("ohne Freigabe: %d", l)
	}

	// Freigabe: einmal, mit Audit-Log; danach ohne Höchstmenge.
	if _, err := st.ReleaseBackupRun(octx, cli, second, t0.Add(5*day)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReleaseBackupRun(octx, cli, second, t0.Add(5*day)); err != store.ErrNotHalted {
		t.Fatalf("zweite Freigabe: %v", err)
	}
	if _, err := st.ReleaseBackupRun(octx, cli, strings.Repeat("0", 32), t0); err != store.ErrNotFound {
		t.Fatalf("unbekannter Lauf: %v", err)
	}
	if h := halted(); len(h) != 0 {
		t.Fatalf("nach der Freigabe: %+v", h)
	}
	if l := limit(); l != 0 {
		t.Fatalf("nach der Freigabe: %d", l)
	}
	r, _ := st.GetBackupRun(octx, second)
	if r.ReleasedBy != "d.admin" || r.ReleasedAt.IsZero() {
		t.Fatalf("Lauf: %+v", r)
	}
	if e, err := st.AuditFor(octx, []string{"backup.release"}, 5); err != nil || len(e) != 1 || e[0].Target != id {
		t.Fatalf("Audit-Log: %+v %v", e, err)
	}

	// Ein abgebrochener Lauf dazwischen hebt die Freigabe nicht auf, ein
	// Stand schon.
	run(t0.Add(6*day), 5e9, store.BackupAborted)
	if l := limit(); l != 0 {
		t.Fatalf("nach Abbruch: %d", l)
	}
	run(t0.Add(7*day), 40e9, store.BackupDone)
	if l := limit(); l == 0 {
		t.Fatal("nach dem Stand weiter ohne Höchstmenge")
	}
}
