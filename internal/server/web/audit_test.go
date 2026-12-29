package web

import (
	"context"
	"html"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Das Audit-Log nennt PCs beim Namen, auch gelöschte, und zeigt immer auch
// den Eintrag selbst: Ein PC, der sich wie ein Konto nennt, fällt so auf.
func TestAuditNames(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	ctx, cli := context.Background(), store.Actor{User: "cli"}
	fake := e.enroll("d.admin", "0.10.4", false)
	gone := e.enroll("LAGER-03", "0.10.4", false)
	if err := e.st.RevokeAgent(ctx, cli, gone, "", e.now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DeleteAgent(ctx, cli, gone, e.now); err != nil {
		t.Fatal(err)
	}
	e.st.Record(ctx, cli, "setting.set", "pc:"+fake, "tray=true", e.now)
	e.st.Record(ctx, cli, "job.create", strings.Repeat("0", 32), "unbekannter PC", e.now)

	body := html.UnescapeString(e.do("GET", "/audit", nil).Body.String())
	raw := func(s string) string { return `<span class="rawid" title="` + s + `">` + s + `</span>` }
	for _, want := range []string{
		`<td>d.admin` + raw("agent:"+fake) + `</td>`,
		`<td>d.admin` + raw("pc:"+fake) + `</td>`,
		`<td>LAGER-03` + raw(gone) + `</td>`,
		`<td>d.admin</td>`, // das Konto, ohne Kennung
		`<td class="mono">` + strings.Repeat("0", 32) + `</td>`,
		`<td class="mono">user:d.admin</td>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Audit-Seite ohne %s", want)
		}
	}
}
