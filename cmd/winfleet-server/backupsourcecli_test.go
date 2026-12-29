package main

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestBackupSource(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(data, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	serial := int64(0)
	enroll := func(host string) string {
		t.Helper()
		tok, _, err := st.CreateEnrollmentToken(ctx, cliActor, "", store.DefaultTokenTTL, now)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		sign := func(string) (*x509.Certificate, error) {
			return &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now, NotAfter: now.Add(time.Hour)}, nil
		}
		id, _, err := st.Enroll(ctx, tok, protocol.EnrollRequest{Hostname: host, Version: protocol.MinAgentBackup,
			OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}, "10.0.0.7", sign, now)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	old, neu := enroll("PC-07"), enroll("PC-07")
	run := func(args ...string) error {
		return backupSourceCmd(append([]string{args[0], "-data", data}, args[1:]...))
	}
	if err := run("set", "-agent", neu, "-from", old); !errors.Is(err, store.ErrSourceActive) {
		t.Fatalf("aktiver alter PC: %v", err)
	}
	if err := st.RevokeAgent(ctx, cliActor, old, "neu aufgesetzt", now); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"set", "-agent", neu}, {"set", "-agent", neu, "-from", "x"}, {"set", "-from", old}, {"set", "-agent", neu, "-from", neu}, {"weg", "-agent", neu}} {
		if err := run(bad...); err == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	if err := run("set", "-agent", neu, "-from", old); err != nil {
		t.Fatal(err)
	}
	if r, err := st.RestoreSource(ctx, neu); err != nil || r.SourceID != old || r.SourceName != "PC-07" {
		t.Errorf("%+v %v", r, err)
	}
	if err := run("show", "-agent", neu); err != nil {
		t.Error(err)
	}
	if err := run("clear", "-agent", neu); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RestoreSource(ctx, neu); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("nach clear: %v", err)
	}
	if list, err := st.AuditFor(ctx, []string{"backup.restore-source"}, 5); err != nil || len(list) != 2 {
		t.Errorf("Audit-Log: %+v %v", list, err)
	}
}
