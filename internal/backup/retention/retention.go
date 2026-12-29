// Package retention wählt die Stände, die nach der Regel der Aufbewahrung
// bleiben (S10). Es kennt nur Zeitpunkte und IDs, kein Repository.
package retention

import (
	"errors"
	"slices"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Rule ist die Regel der Aufbewahrung.
//
// Daily und Monthly zählen Tage und Monate, an denen es einen Stand gibt,
// nicht Kalendertage: Ein PC, der zwei Wochen aus war, verliert dadurch
// keine Stände, und von einem gesperrten PC verschwindet nichts mehr, weil
// keine neuen Stände kommen (I19).
type Rule struct {
	Daily   int // neuester Stand je Tag, für so viele Tage
	Monthly int // neuester Stand je Monat, für so viele Monate
}

// Default ist die Vorgabe aus S10.
var Default = Rule{Daily: 30, Monthly: 12}

// Validate prüft die Grenzen.
func (r Rule) Validate() error {
	if r.Daily < 1 || r.Daily > 3650 {
		return errors.New("Tagesstände: 1 bis 3650")
	}
	if r.Monthly < 0 || r.Monthly > 1200 {
		return errors.New("Monatsstände: 0 bis 1200")
	}
	return nil
}

// Snap ist ein Stand eines PCs.
type Snap struct {
	ID      backup.ID
	Created time.Time
	Keep    bool // dauerhaft behalten (S10)
}

// Select teilt die Stände eines PCs in bleibende und zu löschende. Der
// neueste Stand bleibt immer, ebenso jeder mit Keep. Tage und Monate gelten
// in loc, der Zeitzone des Servers.
func Select(snaps []Snap, r Rule, loc *time.Location) (keep, drop []backup.ID) {
	s := slices.Clone(snaps)
	// Neuester zuerst; bei gleicher Zeit entscheidet die ID, damit das
	// Ergebnis nicht von der Reihenfolge der Eingabe abhängt.
	slices.SortFunc(s, func(a, b Snap) int {
		if c := b.Created.Compare(a.Created); c != 0 {
			return c
		}
		return slices.Compare(b.ID[:], a.ID[:])
	})
	days, months := map[string]bool{}, map[string]bool{}
	for i, x := range s {
		t := x.Created.In(loc)
		day, month := t.Format("2006-01-02"), t.Format("2006-01")
		k := i == 0 || x.Keep
		if !days[day] && len(days) < r.Daily {
			days[day] = true
			k = true
		}
		if !months[month] && len(months) < r.Monthly {
			months[month] = true
			k = true
		}
		if k {
			keep = append(keep, x.ID)
		} else {
			drop = append(drop, x.ID)
		}
	}
	return keep, drop
}
