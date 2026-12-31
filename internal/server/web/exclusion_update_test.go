package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Ausnahme für ein Update ohne KB-Nummer (E48): „Ausnehmen“ füllt das
// Formular aus, die Liste nennt den Titel und behält ihn, auch wenn kein PC
// das Update mehr anbietet.
func TestExcludeByUpdateID(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	csrf := e.loggedIn()
	ctx := context.Background()
	a := e.enroll("BUERO-01", "0.11.0", false)
	const uid = "11111111-2222-3333-4444-555555555555"
	st := protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now, Updates: []protocol.PendingUpdate{
		{ID: "update:11111111", UpdateID: uid, Title: "Lenovo - System <i>", Model: "Universal Device", Kind: protocol.UpdateDriver, Skipped: "driver"},
	}}
	if _, err := e.st.SaveUpdateStatus(ctx, a, st); err != nil {
		t.Fatal(err)
	}
	const title = "Lenovo - System &lt;i&gt; · Universal Device"
	body := e.do("GET", "/ausnahmen?bereich=pc:"+a+"&art=update&ziel="+uid, nil).Body.String()
	wantAll(t, "Formular", body, `value="update" selected`, uid, title)
	if body = e.do("GET", "/ausnahmen?art=quatsch&ziel=x", nil).Body.String(); !strings.Contains(body, `value="package" selected`) {
		t.Error("unbekannte Art nicht verworfen")
	}

	form := url.Values{"csrf": {csrf}, "art": {"update"}, "ziel": {strings.ToUpper(uid)}, "wirkung": {"exclude"}, "bereich": {"pc:" + a}}
	if w := e.do("POST", "/ausnahmen", form); w.Code != http.StatusSeeOther {
		t.Fatalf("anlegen: %d\n%s", w.Code, w.Body.String())
	}
	st.Updates = nil
	if _, err := e.st.SaveUpdateStatus(ctx, a, st); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "Liste", e.do("GET", "/ausnahmen", nil).Body.String(), title, uid)
	rules, err := e.st.ExclusionRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].Target != uid || rules[0].Scope != store.ScopePC {
		t.Fatalf("%+v %v", rules, err)
	}
	// Bearbeiten behält den Titel.
	form.Set("grund", "macht Ärger")
	if w := e.do("POST", "/ausnahmen/"+itoa(rules[0].ID)+"/bearbeiten", form); w.Code != http.StatusSeeOther {
		t.Fatalf("bearbeiten: %d", w.Code)
	}
	if rules, _ = e.st.ExclusionRules(ctx); rules[0].Label == "" || rules[0].Reason != "macht Ärger" {
		t.Errorf("%+v", rules)
	}
	form.Set("ziel", "keine-kennung")
	if w := e.do("POST", "/ausnahmen", form); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("falsche Kennung: %d", w.Code)
	}
}
