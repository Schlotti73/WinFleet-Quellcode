package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// E36: Zustand der automatischen Installation im PC-Detail; gescheitert auch
// in der Übersicht.
func TestAutoUpdateShown(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a := e.enroll("BUERO-01", "0.10.1", false)
	get := func(p string) string { return e.do("GET", p, nil).Body.String() }
	set := func(s protocol.AutoUpdateStatus) {
		t.Helper()
		if err := e.st.SaveAutoUpdate(context.Background(), a, s); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(get("/pcs/"+a), "Automatische Installation durch Windows:") {
		t.Error("Zustand ohne Meldung gezeigt")
	}
	set(protocol.AutoUpdateStatus{CheckedAt: e.now, State: protocol.AutoUpdateOff})
	body := get("/pcs/" + a)
	wantAll(t, "PC-Seite", body, `<span class="badge t-ok">abgeschaltet</span>`)
	if strings.Contains(body, "wieder eingeschaltet") || strings.Contains(get("/"), "Automatik von Windows an") {
		t.Error("Hinweis ohne Grund")
	}
	set(protocol.AutoUpdateStatus{CheckedAt: e.now, State: protocol.AutoUpdateOff, ResetAt: e.now.Add(-time.Hour)})
	wantAll(t, "PC-Seite", get("/pcs/"+a), "wieder eingeschaltet, WinFleet hat sie abgeschaltet")
	set(protocol.AutoUpdateStatus{CheckedAt: e.now, State: protocol.AutoUpdateFailed, Detail: "<b>Zugriff"})
	wantAll(t, "PC-Seite", get("/pcs/"+a), "lässt sich nicht abschalten", "&lt;b&gt;Zugriff")
	wantAll(t, "Übersicht", get("/"), "Automatik von Windows an")
}
