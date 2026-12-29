package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/live"
)

// Auswertung im Hintergrund: höchstens eine zugleich, Ergebnis gespeichert,
// Fehler auf der Seite, Namen von Profilen maskiert, CSV.
func TestAnalysis(t *testing.T) {
	e := newEnv(t)
	e.srv.Live = live.New()
	csrf := e.loggedIn()
	if body := e.do("GET", "/speicher/analyse", nil).Body.String(); !strings.Contains(body, "noch nicht eingerichtet") {
		t.Error("ohne Datensicherung")
	}
	idA, idB := e.enroll("=BUERO-07", "0.10.4", false), e.enroll("LAGER-03", "0.10.4", false)
	a, _ := backup.ParseID(idA)
	b, _ := backup.ParseID(idB)
	last, _ := backup.NewID() // sein Stand landet in der Karenz
	e.srv.Data, _ = storageRepo(t, e.now, a, b, last)

	gate, entered := make(chan struct{}), make(chan struct{}, 9)
	fail := error(nil)
	e.srv.BackupRead = func(ctx context.Context, fn func(*repo.Store) error) error {
		entered <- struct{}{}
		<-gate
		if fail != nil {
			return fail
		}
		return e.srv.lockedRepo(ctx, fn)
	}
	wait := func() {
		t.Helper()
		for range 500 {
			e.srv.analysis.mu.Lock()
			idle := e.srv.analysis.since.IsZero()
			e.srv.analysis.mu.Unlock()
			if idle {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("Auswertung endet nicht")
	}
	start := func(pc, pc2 string) string {
		t.Helper()
		w := e.do("POST", "/speicher/analyse", url.Values{"csrf": {csrf}, "pc": {pc}, "pc2": {pc2}})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("Start: %d %s", w.Code, w.Body.String())
		}
		return w.Header().Get("Location")
	}
	two := start(idA, idB)
	<-entered
	if loc := start("", ""); !strings.Contains(loc, "ok=schon") {
		t.Errorf("zweite zugleich: %s", loc)
	}
	wantAll(t, "läuft", e.do("GET", two, nil).Body.String(), "Auswertung für =BUERO-07 und LAGER-03 läuft seit")
	gate <- struct{}{}
	wait()
	body := e.do("GET", two, nil).Body.String()
	wantAll(t, "Ergebnis", body, "Je PC, alle Stände", "LAGER-03, letzter Stand", "Größte Ordner", "Gleiche Pfade in beiden Ständen", "gleicher Inhalt", `C:\`)
	if strings.Contains(body, "läuft seit") {
		t.Error("läuft angeblich noch")
	}
	_, q, _ := strings.Cut(two, "wahl=")
	w := e.do("GET", "/speicher/analyse.csv?wahl="+q, nil)
	csv := w.Body.String()
	wantAll(t, "CSV", csv, "Je PC, alle Stände;'=BUERO-07;", "Ordner;LAGER-03;C:\\;2;", "Gleiche Pfade;'=BUERO-07 und LAGER-03;gleicher Inhalt;1;200000")

	// Während der Wartung: Hinweis statt Ergebnis, das alte bleibt.
	fail = backuprepo.ErrBusy
	start(idA, idB)
	gate <- struct{}{}
	wait()
	wantAll(t, "belegt", e.do("GET", two, nil).Body.String(), "Die Wartung des Repositorys läuft gerade", "Gleiche Pfade in beiden Ständen")

	for _, bad := range []string{"../../winfleet", "x", idA + "+" + idB + "+" + idA} {
		if w := e.do("GET", "/speicher/analyse.csv?wahl="+url.QueryEscape(bad), nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	if w := e.do("POST", "/speicher/analyse", url.Values{"csrf": {csrf}, "pc": {"x"}}); w.Code != http.StatusBadRequest {
		t.Errorf("falscher PC: %d", w.Code)
	}
}

func TestAnalysisReportsKept(t *testing.T) {
	data := t.TempDir()
	at := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	var first string
	for i := range backuprepo.MaxReports + 2 {
		id, _ := backup.NewID()
		r := backuprepo.Report{PCs: []string{id.String()}, At: at, Stands: []backuprepo.ReportPC{{PC: id.String(),
			Excluded: []protocol.BackupExcluded{{Label: `C:\Users\Erika\Downloads`}}}}}
		if err := backuprepo.SaveReport(data, r); err != nil {
			t.Fatal(err)
		}
		// Reihenfolge über die Änderungszeit, nicht über die Uhr des Tests.
		p := filepath.Join(data, "backup", "analyze", id.String()+".json")
		os.Chtimes(p, at, at.Add(time.Duration(i)*time.Minute))
		if i == 0 {
			first = id.String()
		}
		if got, err := backuprepo.LoadReport(data, id.String()); err != nil || got.Stands[0].Excluded[0].Label != `C:\Users\*\Downloads` {
			t.Fatalf("%+v %v", got, err)
		}
	}
	list, err := backuprepo.Reports(data)
	if err != nil || len(list) != backuprepo.MaxReports {
		t.Fatalf("%d Berichte, %v", len(list), err)
	}
	if _, err := backuprepo.LoadReport(data, first); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("ältester noch da: %v", err)
	}
}
