package schedule

import (
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var berlin = func() *time.Location {
	l, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		panic(err)
	}
	return l
}()

func at(y int, m time.Month, d, h, min int) time.Time {
	return time.Date(y, m, d, h, min, 0, 0, berlin)
}

func pol(ws ...protocol.Window) protocol.Policy {
	p := protocol.DefaultPolicy()
	p.Windows = ws
	return p
}

// Dienstag und Donnerstag 19:00 bis 23:00.
var tueThu = protocol.Window{Days: []int{2, 4}, Start: "19:00", Minutes: 240}

func TestOccurrences(t *testing.T) {
	// 26.11.2026 ist ein Donnerstag.
	occ := Occurrences([]protocol.Window{tueThu}, at(2026, 11, 23, 0, 0), at(2026, 11, 30, 0, 0), berlin)
	if len(occ) != 2 || !occ[0].Start.Equal(at(2026, 11, 24, 19, 0)) || !occ[1].End.Equal(at(2026, 11, 26, 23, 0)) {
		t.Fatalf("%+v", occ)
	}
	// Über Mitternacht: Samstag 22:00 für 6 Stunden, Sonntag 2:00 noch drin.
	night := protocol.Window{Days: []int{6}, Start: "22:00", Minutes: 360}
	if c, ok := Current([]protocol.Window{night}, at(2026, 11, 29, 2, 0), berlin); !ok || !c.Start.Equal(at(2026, 11, 28, 22, 0)) {
		t.Errorf("über Mitternacht: %+v %v", c, ok)
	}
	if n, ok := Next([]protocol.Window{tueThu}, at(2026, 11, 26, 23, 30), berlin); !ok || !n.Equal(at(2026, 12, 1, 19, 0)) {
		t.Errorf("nächstes Fenster: %v", n)
	}
}

func TestDST(t *testing.T) {
	// Sonntag 29.03.2026: 02:00 bis 03:00 fehlt. Ein Fenster um 02:30
	// beginnt um 03:30 Sommerzeit und dauert trotzdem 60 Minuten.
	w := protocol.Window{Days: []int{0}, Start: "02:30", Minutes: 60}
	occ := Occurrences([]protocol.Window{w}, at(2026, 3, 29, 0, 0), at(2026, 3, 29, 23, 0), berlin)
	if len(occ) != 1 || occ[0].Start.Hour() != 3 || occ[0].End.Sub(occ[0].Start) != time.Hour {
		t.Errorf("Frühjahr: %+v", occ)
	}
	// Sonntag 25.10.2026: 02:00 bis 03:00 doppelt. Genau ein Fenster.
	occ = Occurrences([]protocol.Window{w}, at(2026, 10, 25, 0, 0), at(2026, 10, 25, 23, 0), berlin)
	if len(occ) != 1 {
		t.Errorf("Herbst: %+v", occ)
	}
}

func TestDecide(t *testing.T) {
	p := pol(tueThu)
	started := at(2026, 11, 26, 8, 0)
	st := State{Since: at(2026, 11, 1, 0, 0), Handled: at(2026, 11, 24, 19, 0)}

	// Vor dem Fenster nichts, im Fenster fällig.
	if d := Decide(p, st, at(2026, 11, 26, 18, 0), started, 0, berlin); d.Due {
		t.Errorf("vor dem Fenster: %+v", d)
	}
	d := Decide(p, st, at(2026, 11, 26, 19, 5), started, 0, berlin)
	if !d.Due || d.Kind != protocol.RunKindWindow || d.Defer || !d.Occ.Start.Equal(at(2026, 11, 26, 19, 0)) {
		t.Fatalf("im Fenster: %+v", d)
	}
	// Behandelt: im selben Fenster nicht noch einmal.
	st.Handled = d.Occ.Start
	if d := Decide(p, st, at(2026, 11, 26, 20, 0), started, 0, berlin); d.Due {
		t.Errorf("zweimal im selben Fenster: %+v", d)
	}

	// PC war Dienstag und Donnerstag aus: Am Freitag ein Nachholen, nach der
	// Wartezeit, für beide Fenster zusammen.
	st = State{Since: at(2026, 11, 1, 0, 0), Handled: at(2026, 11, 19, 19, 0)}
	friday := at(2026, 11, 27, 8, 0)
	if d := Decide(p, st, friday.Add(5*time.Minute), friday, 0, berlin); !d.Due || !d.Wait {
		t.Errorf("Wartezeit: %+v", d)
	}
	d = Decide(p, st, friday.Add(11*time.Minute), friday, 0, berlin)
	if !d.Due || d.Wait || d.Kind != protocol.RunKindCatchUp || !d.Occ.Start.Equal(at(2026, 11, 26, 19, 0)) {
		t.Fatalf("Nachholen: %+v", d)
	}
	st.Handled = d.Occ.Start
	if d := Decide(p, st, friday.Add(20*time.Minute), friday, 0, berlin); d.Due {
		t.Errorf("zweimal nachgeholt: %+v", d)
	}

	// Keine Fenster vor Since nachholen (neue Policy).
	st = State{Since: at(2026, 11, 27, 7, 0)}
	if d := Decide(p, st, friday.Add(time.Hour), friday, 0, berlin); d.Due {
		t.Errorf("altes Fenster nachgeholt: %+v", d)
	}

	// Angemeldeter Nutzer: dreimal verschieben, beim vierten Anlauf laufen.
	st = State{Since: at(2026, 11, 1, 0, 0), Handled: at(2026, 11, 24, 19, 0)}
	for i := range 4 {
		st.Deferrals = i
		d := Decide(p, st, at(2026, 11, 26, 19, 5), started, 1, berlin)
		if want := i < 3; d.Defer != want || d.Forced == want {
			t.Errorf("Anlauf %d: %+v", i+1, d)
		}
	}
	// Schalter aus: nie verschieben.
	p.DeferWhenUser = false
	if d := Decide(p, st, at(2026, 11, 26, 19, 5), started, 1, berlin); d.Defer || d.Forced {
		t.Errorf("ohne Schalter: %+v", d)
	}
	// Ohne Fenster nie.
	if d := Decide(pol(), st, at(2026, 11, 26, 19, 5), started, 0, berlin); d.Due {
		t.Error("ohne Fenster fällig")
	}
}
