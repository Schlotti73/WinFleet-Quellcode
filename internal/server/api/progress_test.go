package api_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// E35: Der Fortschritt gehört zum Lauf des PCs, erscheint in Active und
// überlebt den Lauf nicht.
func TestBackupProgress(t *testing.T) {
	e := newBackupEnv(t)
	ctx := context.Background()
	c, pc := e.pcClient(true)
	other, _ := e.pcClient(true)
	run, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	p := protocol.BackupProgress{Phase: protocol.BackupPhaseFiles, Volume: "C:", Total: protocol.BackupCount{Files: 10, Bytes: 1000},
		Done: protocol.BackupCount{Files: 4, Bytes: 400}, Read: 300}
	if err := c.BackupProgress(ctx, run.RunID, p); err != nil {
		t.Fatal(err)
	}
	a := e.bk.Active()
	if len(a) != 1 || a[0].AgentID != pc.String() || !a[0].First || a[0].BackupProgress != p {
		t.Fatalf("Active: %+v", a)
	}
	if n, ok := a[0].Percent(); !ok || n != 40 {
		t.Errorf("Prozent %d %v", n, ok)
	}
	status := func(err error) int {
		var ae *client.APIError
		if !errors.As(err, &ae) {
			return 0
		}
		return ae.Status
	}
	if err := other.BackupProgress(ctx, run.RunID, p); status(err) != http.StatusNotFound {
		t.Errorf("Meldung zum Lauf eines anderen PCs: %v", err)
	}
	for _, bad := range []protocol.BackupProgress{{Phase: "x"}, {Phase: "files", Volume: "C:\n"}, {Phase: "files", Read: -1}, {Phase: "files", Volume: strings.Repeat("x", 101)}} {
		if err := c.BackupProgress(ctx, run.RunID, bad); status(err) != http.StatusBadRequest {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if err := c.BackupEnd(ctx, run.RunID, protocol.BackupEndRequest{Status: protocol.BackupEndAborted, Reason: "window_end"}); err != nil {
		t.Fatal(err)
	}
	if a := e.bk.Active(); len(a) != 0 {
		t.Errorf("nach dem Ende noch aktiv: %+v", a)
	}
	if err := c.BackupProgress(ctx, run.RunID, p); status(err) != http.StatusNotFound {
		t.Errorf("Meldung nach dem Ende: %v", err)
	}
}

// Zahlen aus den Berichten für die Tabelle der Läufe und Summe der ersten
// Sicherung.
func TestBackupRunFigures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id := e.enroll().AgentID
	at := time.Now().Add(-10 * time.Hour)
	for i, rep := range []string{`{"seconds":120,"read":{"files":2,"bytes":5000}}`, ""} {
		run := strings.Repeat(string(rune('1'+i)), 32)
		if err := e.store.StartBackupRun(ctx, store.BackupRun{ID: run, AgentID: id, Trigger: "schedule", PolicyVersion: "v", StartedAt: at.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := e.store.AddBackupUpload(ctx, run, 1, 700, 600); err != nil {
			t.Fatal(err)
		}
		if rep != "" {
			if err := e.store.SetBackupReport(ctx, run, []byte(rep)); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.store.EndBackupRun(ctx, run, store.BackupAborted, "window_end", "", at.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := e.store.BackupRunFigures(ctx, id, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := f[strings.Repeat("1", 32)]; got.Seconds != 120 || got.Read != 5000 {
		t.Errorf("Zahlen: %+v", f)
	}
	if got := f[strings.Repeat("2", 32)]; got.Seconds != 0 || got.Read != 0 {
		t.Errorf("Lauf ohne Bericht: %+v", got)
	}
	if n, err := e.store.BackupUploadedTotal(ctx, id); err != nil || n != 1400 {
		t.Errorf("Summe %d %v", n, err)
	}
}
