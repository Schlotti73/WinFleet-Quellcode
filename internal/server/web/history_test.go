package web

import (
	"context"
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

const gb = 1_000_000_000

// TestBuildHistory: Zuwachs je Tag zum vorigen Messpunkt, bei Lücken als
// Mittel; der Zeitraum schneidet ältere Punkte ab, rechnet aber ihren
// Zuwachs mit.
func TestBuildHistory(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.Local)
	pts := []store.StoragePoint{
		{Day: "2026-08-01", Stored: 50 * gb, Unique: 60 * gb, Logical: 600 * gb},
		{Day: "2026-12-15", Stored: 100 * gb, Unique: 140 * gb, Logical: 2800 * gb, Snapshots: 10},
		{Day: "2026-12-16", Stored: 102 * gb, Unique: 143 * gb, Logical: 2900 * gb},
		{Day: "2026-12-19", Stored: 99 * gb, Unique: 139 * gb, Logical: 3000 * gb, Used: 400 * gb, Total: 2000 * gb},
	}
	v := buildHistory(pts, 30, now)
	if v.First != "01.08.2026" || len(v.Charts) != 4 || len(v.Rows) != 3 {
		t.Fatalf("Aufbau: %+v", v)
	}
	if v.Rows[0].Day != "19.12.2026" || v.Rows[0].Growth != "−1,0 GB (Mittel über 3 Tage)" || v.Rows[0].Used != "400,0 GB von 2,0 TB" {
		t.Errorf("neueste Zeile: %+v", v.Rows[0])
	}
	if v.Rows[1].Growth != "+2,0 GB" {
		t.Errorf("Vortag: %+v", v.Rows[1])
	}
	// Der erste Punkt im Zeitraum hat einen Vorgänger außerhalb.
	if !strings.HasPrefix(v.Rows[2].Growth, "+") || v.Rows[2].Factor != "20×" {
		t.Errorf("erster Punkt im Zeitraum: %+v", v.Rows[2])
	}
	stored, growth, dedup, rate := v.Charts[0], v.Charts[1], v.Charts[2], v.Charts[3]
	if stored.Value != "99,0 GB" || stored.Line == "" || stored.Area == "" || stored.End == nil || len(stored.Hits) != 3 {
		t.Errorf("Gespeichert: %+v", stored)
	}
	if len(growth.Bars) != 3 || !growth.Bars[2].Neg || growth.Bars[1].Neg || growth.Value != "−1,0 GB" {
		t.Errorf("Zuwachs: %+v", growth.Bars)
	}
	if !strings.Contains(growth.Sub, "Median") {
		t.Errorf("Zuwachs ohne Median: %q", growth.Sub)
	}
	if dedup.Value != "22×" || rate.Value != "29 %" {
		t.Errorf("Raten: %q %q", dedup.Value, rate.Value)
	}
	// Balken unter der Null liegen unter der Grundlinie.
	if b := growth.Bars[2]; b.Y < growth.Base-0.01 {
		t.Errorf("negativer Balken über der Grundlinie: %+v, Grundlinie %v", b, growth.Base)
	}
	for _, c := range v.Charts {
		if len(c.Grid) < 2 || len(c.XLabels) != 3 {
			t.Errorf("%s: Gitter %v, Beschriftung %v", c.Title, c.Grid, c.XLabels)
		}
		for _, h := range c.Hits {
			if h.X < chartL || h.X > chartW-chartR || h.Title == "" {
				t.Errorf("%s: Punkt außerhalb oder ohne Tooltip: %+v", c.Title, h)
			}
		}
	}

	// Alles: auch der Punkt vom August.
	if v := buildHistory(pts, 0, now); len(v.Rows) != 4 || v.Rows[3].Growth != "–" {
		t.Errorf("alles: %+v", v.Rows)
	}
	// Ein einzelner Punkt: Linie ohne Pfad, aber mit Endpunkt.
	v = buildHistory(pts[3:], 90, now)
	if c := v.Charts[0]; c.Line != "" || c.End == nil || len(v.Charts[1].Bars) != 0 || v.Charts[1].Value != "–" {
		t.Errorf("ein Punkt: %+v", v.Charts[:2])
	}
	if v := buildHistory(nil, 90, now); v.Charts != nil || v.First != "" {
		t.Errorf("ohne Punkte: %+v", v)
	}
}

func TestNiceScale(t *testing.T) {
	for _, c := range []struct{ lo, hi, wlo, whi, wstep float64 }{
		{0, 212e9, 0, 250e9, 50e9},
		{-1e9, 2e9, -1e9, 2e9, 1e9},
		{0, 0, 0, 1, 0.2},
		{0, 23.7, 0, 25, 5},
	} {
		lo, hi, step := niceScale(c.lo, c.hi, 5)
		if lo != c.wlo || hi != c.whi || step != c.wstep {
			t.Errorf("niceScale(%v, %v) = %v %v %v", c.lo, c.hi, lo, hi, step)
		}
	}
	if got := num(0.30000000000000004); got != "0,3" {
		t.Errorf("num: %q", got)
	}
	if got := sizeTick(200e9); got != "200 GB" {
		t.Errorf("sizeTick: %q", got)
	}
	if got := sizeTick(-1.5e9); got != "−1,5 GB" {
		t.Errorf("sizeTick negativ: %q", got)
	}
}

// TestStorageHistoryPage: Die Seite zeigt die Diagramme und den gewählten
// Zeitraum; die CSV enthält je Tag eine Zeile gesamt und eine je PC.
// Messpunkte von vor dem Einrichten des Repositorys stehen nur in der CSV.
func TestStorageHistoryPage(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	id := e.enroll("=BUERO-01", "0.9.1", false)
	pc, _ := backup.ParseID(id)
	data, _ := storageRepo(t, e.now.Add(-36*time.Hour), pc)
	e.srv.Data = data

	body := e.do("GET", "/speicher", nil).Body.String()
	if !strings.Contains(body, "Der Zeitverlauf beginnt mit dem ersten Aufräumen") || strings.Contains(body, "verlauf.csv") {
		t.Fatalf("ohne Messpunkte:\n%s", body)
	}

	ctx := context.Background()
	day := func(d int) string { return e.now.Local().AddDate(0, 0, d).Format(time.DateOnly) }
	old := store.StoragePoint{Day: day(-5), At: e.now.Add(-5 * 24 * time.Hour), Snapshots: 77, Logical: 777 * gb, Unique: 777 * gb, Stored: 777 * gb, Packs: 7}
	if err := e.st.SaveStoragePoint(ctx, old); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/speicher", nil).Body.String(); !strings.Contains(body, "Der Zeitverlauf beginnt mit dem ersten Aufräumen") || strings.Contains(body, size(777*gb)) {
		t.Fatalf("Messpunkt eines früheren Repositorys gezeigt:\n%s", body)
	}
	for i, stored := range []int64{100 * gb, 103 * gb} {
		p := store.StoragePoint{Day: day(i - 1), At: e.now.Add(time.Duration(i-1) * 24 * time.Hour), Snapshots: 4 + i,
			Logical: 2000 * gb, Unique: 140 * gb, Stored: stored, Packs: 9, Used: 500 * gb, Total: 2000 * gb,
			PCs: []store.StoragePointPC{{PC: id, Snapshots: 4 + i, Logical: 2000 * gb, Own: stored, Shared: 0}}}
		if err := e.st.SaveStoragePoint(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	body = e.do("GET", "/speicher?tage=30", nil).Body.String()
	for _, want := range []string{"Zeitverlauf", "Zuwachs je Tag", "&#43;3,0 GB", `class="line"`, `<rect class="barp"`, "<title>", `aria-current="true">30 Tage`, "Werte als Tabelle", "/speicher/verlauf.csv"} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite ohne %q", want)
		}
	}
	if strings.Contains(body, size(777*gb)) {
		t.Error("Messpunkt eines früheren Repositorys gezeigt")
	}
	if t.Failed() {
		t.Log(body)
	}
	// Unbekannter Zeitraum: Vorgabe.
	if body := e.do("GET", "/speicher?tage=7", nil).Body.String(); !strings.Contains(body, `aria-current="true">90 Tage`) {
		t.Error("unbekannter Zeitraum nicht auf 90 Tage gesetzt")
	}

	w := e.do("GET", "/speicher/verlauf.csv", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="winfleet-speicher-verlauf-`) {
		t.Fatalf("CSV: %d %v", w.Code, w.Header())
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff")))
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 6 || recs[1][7] != "777000000000" {
		t.Fatalf("CSV ohne den Messpunkt des früheren Repositorys: %q", recs)
	}
	recs = slices.Delete(recs, 1, 2)
	if recs[0][0] != "Tag" || recs[1][2] != "alle" || recs[1][7] != "100000000000" || recs[2][2] != id || recs[4][8] != "103000000000" {
		t.Fatalf("CSV: %q", recs)
	}
	if recs[2][3] != "'=BUERO-01" {
		t.Errorf("Name als Formel nicht entschärft: %q", recs[2][3])
	}
}
