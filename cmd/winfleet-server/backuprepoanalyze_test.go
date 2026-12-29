package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TestRepoAnalyze: Übersicht ohne PC, Inhalt und Ausschlüsse mit einem,
// Vergleich mit zweien; PCs nach Name oder ID, mehrdeutige Namen abgelehnt.
func TestRepoAnalyze(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "ca", "ca.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	serial := int64(0)
	enroll := func(host string) backup.ID {
		t.Helper()
		serial++
		tok, _, err := st.CreateEnrollmentToken(ctx, cliActor, "", store.DefaultTokenTTL, now)
		if err != nil {
			t.Fatal(err)
		}
		sign := func(string) (*x509.Certificate, error) {
			return &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now, NotAfter: now.Add(time.Hour)}, nil
		}
		id, _, err := st.Enroll(ctx, tok, protocol.EnrollRequest{Hostname: host, Version: protocol.MinAgentBackup,
			OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}, "10.0.0.7", sign, now)
		if err != nil {
			t.Fatal(err)
		}
		pc, err := backup.ParseID(id)
		if err != nil {
			t.Fatal(err)
		}
		return pc
	}
	a, b := enroll("BUERO-01"), enroll("LAGER-03")
	enroll("DOPPELT")
	enroll("doppelt")
	gone, _ := backup.NewID() // gelöschter PC, sein Stand liegt noch da

	_, code, err := backuprepo.Init(data, filepath.Join(t.TempDir(), "repo"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backuprepo.VerifyCode(data, code); err != nil {
		t.Fatal(err)
	}
	analyze := func(args ...string) string {
		t.Helper()
		return capture(t, func() error { return repoAnalyzeCmd(append([]string{"-data", data}, args...)) })
	}
	if out := analyze(); !strings.Contains(out, "Noch kein Stand") {
		t.Fatalf("leeres Repository:\n%s", out)
	}
	rs, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	// 45 MB, wegen der Wiederholung nach Deduplizierung nur rund 20 MB.
	same := bytes.Repeat([]byte("WinFleet "), 5e6)
	snap := putSnapshot(t, rs, a, same)
	putSnapshot(t, rs, b, same)
	putSnapshot(t, rs, gone, []byte("anders"))
	rs.Index.Close()

	run, _ := backup.NewID()
	if err := st.StartBackupRun(ctx, store.BackupRun{ID: run.String(), AgentID: a.String(), Trigger: "schedule", PolicyVersion: "v", StartedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishBackupRun(ctx, run.String(), snap.String(), "", 1, int64(len(same)), now); err != nil {
		t.Fatal(err)
	}
	rep, _ := json.Marshal(protocol.BackupReport{Excluded: []protocol.BackupExcluded{
		{Source: protocol.SourceRule, Label: `D:\Temp`, BackupCount: protocol.BackupCount{Files: 3, Bytes: 5e9}},
		{Source: protocol.SourceFixed, Label: `C:\Windows`},
	}})
	if err := st.SetBackupReport(ctx, run.String(), rep); err != nil {
		t.Fatal(err)
	}

	out := analyze()
	for _, want := range []string{"BUERO-01", "LAGER-03", gone.String(), "0.02 GB", "Genutzt von so vielen PCs"} {
		if !strings.Contains(out, want) {
			t.Errorf("Übersicht ohne %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "letzter Stand") {
		t.Errorf("Übersicht mit Stand:\n%s", out)
	}
	// Flag nach dem Namen, Name in anderer Schreibweise.
	out = analyze("buero-01", "-top", "1")
	win, tmp := strings.Index(out, `C:\Windows`), strings.Index(out, `D:\Temp`)
	if !strings.Contains(out, "BUERO-01, letzter Stand "+snap.String()) || !strings.Contains(out, "nicht gezählt") || win < 0 || tmp >= 0 {
		t.Errorf("ein PC:\n%s", out)
	}
	if out = analyze(a.String(), "LAGER-03"); !strings.Contains(out, "1 Dateien  0.04 GB  gleicher Inhalt") || !strings.Contains(out, `D:\Temp`) {
		t.Errorf("zwei PCs:\n%s", out)
	}
	// Gelöschter PC: nur mit der ID, ohne Bericht.
	if out = analyze(gone.String()); !strings.Contains(out, "1 Dateien") || strings.Contains(out, "Ausgenommen") {
		t.Errorf("gelöschter PC:\n%s", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"doppelt"}, "mehrere PCs"},
		{[]string{"FEHLT"}, "kein PC"},
		{[]string{"BUERO-01", a.String()}, "zweimal derselbe"},
		{[]string{"a", "b", "c"}, "höchstens zwei"},
		{[]string{"-top", "0"}, "-top"},
	} {
		if err := repoAnalyzeCmd(append([]string{"-data", data}, c.args...)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}
