package backuprun

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

var octx = context.Background()

func overdueStore(t *testing.T, t0 time.Time) (*store.Store, string) {
	t.Helper()
	st, err := store.Open(octx, filepath.Join(t.TempDir(), "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cli := store.Actor{User: "cli"}
	tok, _, err := st.CreateEnrollmentToken(octx, cli, "", store.DefaultTokenTTL, t0)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(string) (*x509.Certificate, error) {
		return &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: t0, NotAfter: t0.Add(365 * 24 * time.Hour)}, nil
	}
	req := protocol.EnrollRequest{Hostname: "PC-01", Version: protocol.MinAgentBackup,
		OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}
	id, _, err := st.Enroll(octx, tok, req, "10.0.0.5", sign, t0)
	if err != nil {
		t.Fatal(err)
	}
	return st, id
}

func setBackup(t *testing.T, st *store.Store, key string, v any, now time.Time) {
	t.Helper()
	b, _ := json.Marshal(v)
	if _, err := st.SetSettings(octx, store.Actor{User: "cli"}, store.ScopeGlobal, "", map[string]json.RawMessage{key: b}, now); err != nil {
		t.Fatal(err)
	}
}

func overdue(t *testing.T, st *store.Store, now time.Time) []Overdue {
	t.Helper()
	list, err := FindOverdue(octx, st, now)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestOverdue(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	st, id := overdueStore(t, t0)

	// Ohne eingeschaltete Sicherung nie überfällig, auch nach Wochen.
	if err := TrackActive(octx, st, t0); err != nil {
		t.Fatal(err)
	}
	if l := overdue(t, st, t0.Add(30*day)); len(l) != 0 {
		t.Fatalf("ohne Sicherung: %+v", l)
	}

	// Eingeschaltet: Die Frist beginnt mit dem Eintrag der Wartung.
	setBackup(t, st, policy.KeyBackupEnabled, true, t0)
	t1 := t0.Add(day)
	if err := TrackActive(octx, st, t1); err != nil {
		t.Fatal(err)
	}
	if err := TrackActive(octx, st, t1.Add(day)); err != nil { // ändert since nicht
		t.Fatal(err)
	}
	if l := overdue(t, st, t1.Add(3*day-time.Minute)); len(l) != 0 {
		t.Fatalf("zu früh: %+v", l)
	}
	l := overdue(t, st, t1.Add(3*day))
	if len(l) != 1 || !l[0].First || !l[0].Since.Equal(t1) || l[0].Hostname != "PC-01" {
		t.Fatalf("erste Sicherung ohne Lauf: %+v", l)
	}

	// Erste Sicherung über mehrere Fenster: Fortschritt schiebt die Frist.
	run := func(rid string, at time.Time, upload int64, done bool) {
		t.Helper()
		if err := st.StartBackupRun(octx, store.BackupRun{ID: rid, AgentID: id, Trigger: "schedule", PolicyVersion: "v", StartedAt: at}); err != nil {
			t.Fatal(err)
		}
		if upload > 0 {
			if err := st.AddBackupUpload(octx, rid, 1, upload, upload); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		if done {
			err = st.FinishBackupRun(octx, rid, strings.Repeat("a", 32), strings.Repeat("b", 64), 1, upload, at.Add(time.Hour))
		} else {
			err = st.EndBackupRun(octx, rid, store.BackupAborted, "window_end", "", at.Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	run("r1", t1.Add(2*day), 5<<30, false)
	if l := overdue(t, st, t1.Add(4*day)); len(l) != 0 {
		t.Fatalf("erste Sicherung mit Fortschritt: %+v", l)
	}
	run("r2", t1.Add(3*day), 0, false) // ohne Zuwachs zählt nicht
	if l := overdue(t, st, t1.Add(5*day+2*time.Hour)); len(l) != 1 || !l[0].First {
		t.Fatalf("erste Sicherung steht: %+v", l)
	}

	// Mit Stand zählt nur der Stand, nicht mehr der Fortschritt.
	run("r3", t1.Add(6*day), 1<<20, true)
	if l := overdue(t, st, t1.Add(9*day)); len(l) != 0 {
		t.Fatalf("nach Stand: %+v", l)
	}
	run("r4", t1.Add(8*day), 1<<20, false)
	l = overdue(t, st, t1.Add(9*day+2*time.Hour))
	if len(l) != 1 || l[0].First || !l[0].Since.Equal(t1.Add(6*day+time.Hour)) {
		t.Fatalf("Stand zu alt: %+v", l)
	}
	if !strings.Contains(l[0].Text(t1.Add(9*day+2*time.Hour)), "seit 3 Tagen") {
		t.Fatalf("Text %q", l[0].Text(t1.Add(9*day+2*time.Hour)))
	}

	// Schwelle je Bereich einstellbar.
	setBackup(t, st, policy.KeyBackupOverdue, 7, t0)
	if l := overdue(t, st, t1.Add(9*day+2*time.Hour)); len(l) != 0 {
		t.Fatalf("mit 7 Tagen: %+v", l)
	}

	// Aus und wieder an: Die Frist beginnt neu, der alte Stand zählt nicht.
	setBackup(t, st, policy.KeyBackupEnabled, false, t0)
	if err := TrackActive(octx, st, t1.Add(20*day)); err != nil {
		t.Fatal(err)
	}
	setBackup(t, st, policy.KeyBackupEnabled, true, t0)
	if err := TrackActive(octx, st, t1.Add(30*day)); err != nil {
		t.Fatal(err)
	}
	if l := overdue(t, st, t1.Add(31*day)); len(l) != 0 {
		t.Fatalf("wieder eingeschaltet: %+v", l)
	}

	// Gesperrte PCs sind nie überfällig (I19).
	if l := overdue(t, st, t1.Add(40*day)); len(l) != 1 {
		t.Fatalf("vor der Sperre: %+v", l)
	}
	if err := st.RevokeAgent(octx, store.Actor{User: "cli"}, id, "Test", t1.Add(40*day)); err != nil {
		t.Fatal(err)
	}
	if l := overdue(t, st, t1.Add(41*day)); len(l) != 0 {
		t.Fatalf("gesperrt: %+v", l)
	}

	ps, err := OverdueProblems(octx, st, t1.Add(41*day))
	if err != nil || len(ps) != 0 {
		t.Fatalf("%v %v", ps, err)
	}
}
