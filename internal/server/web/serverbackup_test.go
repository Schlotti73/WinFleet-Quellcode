package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestServerBackupIssue(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if is, ok := serverBackupIssue(time.Time{}, now); !ok || !strings.Contains(is.Text, "noch nie") || is.ID != "" {
		t.Fatalf("ohne Sicherung: %+v %v", is, ok)
	}
	if _, ok := serverBackupIssue(now.Add(-47*time.Hour), now); ok {
		t.Fatal("nach 47 Stunden schon veraltet")
	}
	is, ok := serverBackupIssue(now.Add(-73*time.Hour), now)
	if !ok || !strings.Contains(is.Text, "vor 3 Tagen") || !is.Since.Equal(now.Add(-73*time.Hour)) {
		t.Fatalf("nach 73 Stunden: %+v %v", is, ok)
	}
}

// TestOverviewServerBackup: Die Übersicht zeigt den Hinweis ohne Verweis
// auf einen PC; eine Sicherung im Audit-Log nimmt ihn weg, ein Fehlschlag
// nicht.
func TestOverviewServerBackup(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	ctx := context.Background()
	body := e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, "Serversicherung veraltet") || !strings.Contains(body, `<span class="strong">Server</span>`) || strings.Contains(body, `href="/pcs/"`) {
		t.Fatalf("Hinweis fehlt oder verweist auf einen PC:\n%s", body)
	}
	actor := store.Actor{User: "dienst"}
	if err := e.st.Record(ctx, actor, "server.backup-failed", "E:\\wfbak", "tägliche Sicherung fehlgeschlagen", e.now); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/", nil).Body.String(); !strings.Contains(body, "Serversicherung veraltet") {
		t.Fatal("Fehlschlag zählt als Sicherung")
	}
	if err := e.st.Record(ctx, actor, "server.backup", "winfleet.wfbak", "4 Dateien", e.now); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/", nil).Body.String(); strings.Contains(body, "Serversicherung veraltet") {
		t.Fatal("Hinweis trotz frischer Sicherung")
	}
	e.now = e.now.Add(49 * time.Hour)
	f, err := e.srv.loadFleet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Attention) != 1 || f.Attention[0].Text != "Letzte Sicherung des Servers vor 2 Tagen" {
		t.Fatalf("nach 49 Stunden: %+v", f.Attention)
	}
}
