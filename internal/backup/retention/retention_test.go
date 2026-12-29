package retention

import (
	"slices"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

var berlin, _ = time.LoadLocation("Europe/Berlin")

func id(n int) backup.ID { return backup.ID{byte(n >> 8), byte(n)} }

// daily liefert einen Stand je Tag um 23:30 Uhr Ortszeit, n Tage bis end.
func daily(end time.Time, n int) []Snap {
	var out []Snap
	for i := range n {
		out = append(out, Snap{ID: id(i), Created: end.AddDate(0, 0, -i)})
	}
	return out
}

func TestDefaultYear(t *testing.T) {
	end := time.Date(2026, 12, 19, 23, 30, 0, 0, berlin)
	snaps := daily(end, 400)
	keep, drop := Select(snaps, Default, berlin)
	if len(keep)+len(drop) != 400 {
		t.Fatal("Stände verloren")
	}
	// 30 Tage (19.12. bis 20.11.), dazu der neueste Stand der 10 Monate
	// Oktober bis Januar; Dezember und November sind schon durch die
	// Tagesstände vertreten.
	if len(keep) != 30+10 {
		t.Fatalf("%d Stände bleiben, erwartet 40", len(keep))
	}
	for i := range 30 {
		if !slices.Contains(keep, id(i)) {
			t.Fatalf("Tagesstand %d fehlt", i)
		}
	}
	// Neuester Stand im Oktober ist der 31.10., 49 Tage vor dem 19.12.
	if !slices.Contains(keep, id(49)) || slices.Contains(keep, id(50)) || slices.Contains(keep, id(30)) {
		t.Fatal("Monatsstand Oktober falsch")
	}
}

func TestSameDayAndOrder(t *testing.T) {
	d := time.Date(2026, 12, 19, 10, 0, 0, 0, berlin)
	snaps := []Snap{
		{ID: id(1), Created: d},
		{ID: id(2), Created: d.Add(2 * time.Hour)},
		{ID: id(3), Created: d.Add(-24 * time.Hour)},
	}
	keep, drop := Select(snaps, Rule{Daily: 2}, berlin)
	if !slices.Equal(keep, []backup.ID{id(2), id(3)}) || !slices.Equal(drop, []backup.ID{id(1)}) {
		t.Fatalf("behalten %v, löschen %v", keep, drop)
	}
	slices.Reverse(snaps)
	keep2, _ := Select(snaps, Rule{Daily: 2}, berlin)
	if !slices.Equal(keep, keep2) {
		t.Fatal("Ergebnis hängt von der Reihenfolge ab")
	}
}

func TestDaysWithSnapshotsOnly(t *testing.T) {
	// Zwei Wochen aus: Die Tagesstände davor zählen weiter, nicht die
	// leeren Kalendertage.
	end := time.Date(2026, 12, 19, 23, 0, 0, 0, berlin)
	var snaps []Snap
	for i := range 5 {
		snaps = append(snaps, Snap{ID: id(i), Created: end.AddDate(0, 0, -14-i)})
	}
	keep, drop := Select(snaps, Rule{Daily: 5}, berlin)
	if len(keep) != 5 || len(drop) != 0 {
		t.Fatalf("behalten %d, löschen %d", len(keep), len(drop))
	}
}

func TestKeepAndNewest(t *testing.T) {
	end := time.Date(2026, 12, 19, 23, 0, 0, 0, berlin)
	snaps := daily(end, 10)
	snaps[7].Keep = true
	keep, drop := Select(snaps, Rule{Daily: 1}, berlin)
	if !slices.Equal(keep, []backup.ID{id(0), id(7)}) || len(drop) != 8 {
		t.Fatalf("behalten %v", keep)
	}
}

func TestTimeZone(t *testing.T) {
	// 23:30 und 00:30 Ortszeit sind zwei Tage, in UTC derselbe.
	a := time.Date(2026, 12, 18, 23, 30, 0, 0, berlin)
	b := a.Add(time.Hour)
	snaps := []Snap{{ID: id(1), Created: a.UTC()}, {ID: id(2), Created: b.UTC()}}
	if keep, _ := Select(snaps, Rule{Daily: 2}, berlin); len(keep) != 2 {
		t.Fatal("Tagesgrenze nicht in Ortszeit")
	}
	if keep, _ := Select(snaps, Rule{Daily: 2}, time.UTC); len(keep) != 1 {
		t.Fatal("in UTC ein Tag")
	}
}

func TestValidate(t *testing.T) {
	if Default.Validate() != nil || (Rule{Daily: 0}).Validate() == nil || (Rule{Daily: 1, Monthly: -1}).Validate() == nil {
		t.Fatal("Grenzen")
	}
}
