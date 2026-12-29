package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	agentpolicy "github.com/Schlotti73/WinFleet/internal/agent/policy"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Ohne eingeschaltete Sicherung nennt der Server keine Sicherungs-Policy und
// liefert sie nicht aus; ältere Agents bekommen sie auch eingeschaltet nie
// (E21, I5).
func TestBackupPolicyOnlyWhenEnabledAndNewAgent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	idOld, idNew := e.enroll(), e.enroll()
	cOld, _ := client.New(idOld)
	defer cOld.Close()
	cNew, _ := client.New(idNew)
	defer cNew.Close()
	hbOld := protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: "0.9.18"}
	hbNew := protocol.Heartbeat{Hostname: "PC-02", OS: win11(), Version: protocol.MinAgentBackup}

	check := func(name string, c *client.Client, hb protocol.Heartbeat, wantOn bool) string {
		t.Helper()
		r, err := c.Heartbeat(ctx, hb)
		if err != nil || r.PolicyVersion == "" {
			t.Fatalf("%s: Heartbeat %+v %v", name, r, err)
		}
		p, err := c.BackupPolicy(ctx)
		if !wantOn {
			if r.BackupPolicyVersion != "" || !protocol.BackupOff(r.PolicyVersion, r.BackupPolicyVersion) {
				t.Errorf("%s: Version %q genannt", name, r.BackupPolicyVersion)
			}
			if !client.IsBackupOff(err) {
				t.Errorf("%s: Abruf ohne Sicherung: %+v %v", name, p, err)
			}
			return ""
		}
		if err != nil || p.Validate() != nil || p.Version != r.BackupPolicyVersion || r.BackupPolicyVersion == "" {
			t.Fatalf("%s: %+v %v, Version %q", name, p, err, r.BackupPolicyVersion)
		}
		return p.Version
	}
	check("alt, aus", cOld, hbOld, false)
	check("neu, aus", cNew, hbNew, false)

	set := func(key string, v any) {
		b, _ := json.Marshal(v)
		if err := policy.ValidateBackupValue(key, b); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.SetSettings(ctx, cli, store.ScopeGlobal, "", map[string]json.RawMessage{key: b}, time.Now()); err != nil {
			t.Fatal(err)
		}
		e.api.PolicyChanged()
	}
	set(policy.KeyBackupEnabled, true)
	check("alt, ein", cOld, hbOld, false)
	v1 := check("neu, ein", cNew, hbNew, true)

	// Eine Änderung weckt das Long-Polling mit neuer Version.
	got := make(chan protocol.PollResponse, 1)
	go func() {
		r, _ := cNew.Poll(ctx)
		got <- r
	}()
	time.Sleep(300 * time.Millisecond)
	set(policy.KeyBackupRules, []string{"*.iso"})
	select {
	case r := <-got:
		if r.BackupPolicyVersion == "" || r.BackupPolicyVersion == v1 {
			t.Errorf("Poll mit Version %q", r.BackupPolicyVersion)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Error("Poll nicht geweckt")
	}
	// Der alte Agent bekommt im Poll nie eine Version.
	r, err := cOld.Poll(ctx)
	if err != nil || r.BackupPolicyVersion != "" {
		t.Errorf("Poll alter Agent: %+v %v", r, err)
	}

	// Ausschalten: Der Poll weckt mit leerer Version, das schaltet ab.
	go func() {
		r, _ := cNew.Poll(ctx)
		got <- r
	}()
	time.Sleep(300 * time.Millisecond)
	set(policy.KeyBackupEnabled, false)
	select {
	case r := <-got:
		if !protocol.BackupOff(r.PolicyVersion, r.BackupPolicyVersion) {
			t.Errorf("Poll nach dem Ausschalten: %+v", r)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Error("Poll nach dem Ausschalten nicht geweckt")
	}
	check("neu, wieder aus", cNew, hbNew, false)
}

// Durchlauf mit der Schleife des Agents: Einschalten holt die
// Sicherungs-Policy und speichert sie, Ausschalten verwirft sie.
func TestBackupPolicyLoop(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	id := e.enroll()
	c, err := client.New(id)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bk, err := agentpolicy.OpenBackup(filepath.Join(t.TempDir(), "backup-policy.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	l := &client.Loop{
		Client: c,
		State: func() protocol.Heartbeat {
			return protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: protocol.MinAgentBackup}
		},
		SaveIdentity: func(*client.Identity) error { return nil },
		Backup:       bk,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          e.clock.now,
		MinBackoff:   50 * time.Millisecond,
		MaxBackoff:   200 * time.Millisecond,
	}
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	defer func() { cancel(); <-done }()

	wait := func(name string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: Version %q", name, bk.Version())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if bk.Version() != "" {
		t.Fatal("ohne Einschalten geholt")
	}
	setting := func(v bool) {
		if _, err := e.store.SetSettings(context.Background(), cli, store.ScopePC, id.AgentID,
			map[string]json.RawMessage{policy.KeyBackupEnabled: json.RawMessage(strconv.FormatBool(v))}, time.Now()); err != nil {
			t.Fatal(err)
		}
		e.api.PolicyChanged()
	}
	setting(true)
	wait("eingeschaltet", func() bool { return bk.Version() != "" })
	if p, ok := bk.Current(); !ok || p.Validate() != nil {
		t.Errorf("gespeichert: %+v %v", p, ok)
	}
	setting(false)
	wait("ausgeschaltet", func() bool { return bk.Version() == "" })
}
