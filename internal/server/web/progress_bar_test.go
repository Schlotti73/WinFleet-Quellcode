package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestBarsFromProgress(t *testing.T) {
	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ev := func(kind, part string, index, total int, outcome string) protocol.Progress {
		return protocol.Progress{Kind: kind, Part: part, Index: index, Total: total, Outcome: outcome, At: at}
	}
	events := []protocol.Progress{
		ev(protocol.ProgressPartStart, "winget", 0, 0, ""),
		ev(protocol.ProgressPkgStart, "", 1, 4, ""),
		ev(protocol.ProgressPkgDone, "", 1, 4, protocol.OutcomeUpgraded),
		ev(protocol.ProgressPkgStart, "", 2, 4, ""),
		ev(protocol.ProgressPkgDone, "", 2, 4, protocol.OutcomeFailed),
		ev(protocol.ProgressPkgStart, "", 3, 4, ""),
		ev(protocol.ProgressPartStart, "wu", 0, 0, ""),
	}
	bars := barsFromProgress(events)
	if len(bars) != 1 || bars[0].Title != "Programme (winget)" || bars[0].Text != "2 von 4 fertig, 1 fehlgeschlagen · Paket 3 läuft" {
		t.Fatalf("winget: %+v", bars)
	}
	if s := bars[0].Segs; len(s) != 3 || s[0] != (barSeg{"0.00", "25.00", "seg-ok"}) || s[1] != (barSeg{"25.00", "25.00", "seg-err"}) ||
		s[2] != (barSeg{"50.00", "25.00", "seg-run"}) {
		t.Errorf("Abschnitte: %+v", s)
	}

	// Windows Update: alle beginnen zugleich, dann kommen die Ergebnisse.
	events = append(events,
		ev(protocol.ProgressPkgStart, "", 1, 3, ""), ev(protocol.ProgressPkgStart, "", 2, 3, ""), ev(protocol.ProgressPkgStart, "", 3, 3, ""))
	bars = barsFromProgress(events)
	if len(bars) != 2 || bars[1].Title != "Windows Update" || bars[1].Text != "0 von 3 fertig · 3 werden installiert" {
		t.Fatalf("wu läuft: %+v", bars)
	}
	events = append(events, ev(protocol.ProgressPkgDone, "", 2, 3, protocol.OutcomeInstalled), ev(protocol.ProgressPkgDone, "", 1, 3, protocol.OutcomeInstalled),
		ev(protocol.ProgressPkgDone, "", 3, 3, protocol.OutcomeInstalled))
	if bars = barsFromProgress(events); bars[1].Text != "3 von 3 fertig" || len(bars[1].Segs) != 1 || bars[1].Segs[0].W != "100.00" {
		t.Errorf("wu fertig: %+v", bars[1])
	}

	// Ältere Agents ohne Gesamtzahl: kein Balken.
	old := []protocol.Progress{ev(protocol.ProgressPartStart, "winget", 0, 0, ""), ev(protocol.ProgressPkgStart, "", 0, 0, "")}
	if bars := barsFromProgress(old); len(bars) != 0 {
		t.Errorf("ohne Gesamtzahl: %+v", bars)
	}
}

// Die Liste vorab zeigt offene Pakete; Start und Ende ersetzen den Zustand,
// die Reihenfolge bleibt die der Liste.
func TestStepsQueued(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	q := func(id, name string, i int) protocol.Progress {
		return protocol.Progress{Kind: protocol.ProgressPkgQueued, Package: id, Name: name, From: "1.0", To: "2.0", Index: i, Total: 3, At: at}
	}
	events := []protocol.Progress{
		{Kind: protocol.ProgressPartStart, Part: "winget", At: at},
		q("A.A", "Alpha", 1), q("B.B", "Beta", 2), q("C.C", "Gamma", 3),
		{Kind: protocol.ProgressPkgStart, Package: "A.A", Name: "Alpha", Index: 1, Total: 3, At: at},
		{Kind: protocol.ProgressPkgDone, Package: "A.A", Name: "Alpha", Outcome: protocol.OutcomeUpgraded, Index: 1, Total: 3, At: at},
		{Kind: protocol.ProgressPkgStart, Package: "B.B", Name: "Beta", Index: 2, Total: 3, At: at},
	}
	rows := stepsFromProgress(events)
	var got []string
	for _, r := range rows {
		got = append(got, r.Title+"="+r.State)
	}
	if want := "Programme (winget)=läuft,Alpha=aktualisiert,Beta=läuft,Gamma=offen"; strings.Join(got, ",") != want {
		t.Errorf("Zeilen %v, erwartet %s", got, want)
	}
	if rows[3].Detail != "1.0 → 2.0" || rows[3].Tone != "t-off" {
		t.Errorf("offene Zeile: %+v", rows[3])
	}
	// Der Balken zählt die Liste nicht als begonnen.
	if b := barsFromProgress(events); len(b) != 1 || b[0].Text != "1 von 3 fertig · Paket 2 läuft" {
		t.Errorf("Balken: %+v", b)
	}
}

func TestSessionLeft(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		d    time.Duration
		want int
	}{{30 * time.Minute, 1800}, {1500 * time.Millisecond, 2}, {0, 0}, {-time.Minute, 0}} {
		if got := sessionLeft(now.Add(c.d), now); got != c.want {
			t.Errorf("%v: %d, erwartet %d", c.d, got, c.want)
		}
	}
}

// Jede Seite nach der Anmeldung trägt die Restzeit; /sitzung liefert sie,
// mit dem Kopf ohne zu verlängern.
func TestSessionCountdown(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	w := e.do("GET", "/", nil)
	body := w.Body.String()
	if !strings.Contains(body, `data-left="1800"`) || !strings.Contains(body, `/static/session.js`) ||
		!strings.Contains(body, `id="logout-form"`) {
		t.Fatalf("Kopf ohne Countdown")
	}
	left := func(hdr ...string) int {
		w := e.do("GET", "/sitzung", nil, hdr...)
		if w.Code != http.StatusOK {
			t.Fatalf("/sitzung: %d", w.Code)
		}
		var d struct{ Left int }
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d.Left
	}
	// Eine Seite aus einer früheren Anmeldung bekommt das Token der neuen.
	if w := e.do("GET", "/sitzung", nil, RefreshHeader, "1"); !strings.Contains(w.Body.String(), `"csrf":"`+hidden(body)["csrf"]+`"`) {
		t.Errorf("/sitzung ohne CSRF-Token: %s", w.Body.String())
	}
	e.now = e.now.Add(10 * time.Minute)
	if got := left(RefreshHeader, "1"); got != 1200 {
		t.Errorf("Nachfragen: %d, erwartet 1200", got)
	}
	if got := left(); got != 1800 {
		t.Errorf("Verlängern: %d, erwartet 1800", got)
	}
	// Abgelaufen: Weiterleitung zur Anmeldung, das Skript meldet dann ab.
	e.now = e.now.Add(store.SessionIdle + time.Minute)
	if w := e.do("GET", "/sitzung", nil, RefreshHeader, "1"); w.Code != http.StatusSeeOther {
		t.Errorf("abgelaufen: %d", w.Code)
	}
}
