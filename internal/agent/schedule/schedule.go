// Package schedule entscheidet, wann ein geplanter Lauf startet (E11, E12):
// in einem Wartungsfenster, als Nachholen eines verpassten Fensters nach dem
// Start oder gar nicht, weil jemand angemeldet ist und verschoben wird.
//
// Fenster gelten in der lokalen Zeit des PCs. Bei der Zeitumstellung
// rechnet time.Date: Ein Beginn in der fehlenden Stunde rückt eine Stunde
// vor, eine doppelte Stunde zählt einmal.
package schedule

import (
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Occurrence ist ein konkretes Fenster.
type Occurrence struct {
	Start, End time.Time
}

// Contains meldet, ob t im Fenster liegt.
func (o Occurrence) Contains(t time.Time) bool { return !t.Before(o.Start) && t.Before(o.End) }

// Occurrences liefert alle Fenster, die in [from, to] beginnen oder zu from
// noch laufen, nach Beginn sortiert.
func Occurrences(ws []protocol.Window, from, to time.Time, loc *time.Location) []Occurrence {
	var out []Occurrence
	// Ein Fenster dauert höchstens 24 Stunden: einen Tag früher beginnen.
	day := time.Date(from.In(loc).Year(), from.In(loc).Month(), from.In(loc).Day()-1, 0, 0, 0, 0, loc)
	for !day.After(to) {
		for _, w := range ws {
			if !hasDay(w.Days, int(day.Weekday())) {
				continue
			}
			h, m := w.StartClock()
			start := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
			o := Occurrence{Start: start, End: start.Add(time.Duration(w.Minutes) * time.Minute)}
			if o.End.After(from) && !o.Start.After(to) {
				out = append(out, o)
			}
		}
		day = time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, loc)
	}
	sortOcc(out)
	return out
}

func hasDay(days []int, d int) bool {
	for _, x := range days {
		if x == d {
			return true
		}
	}
	return false
}

func sortOcc(o []Occurrence) {
	for i := 1; i < len(o); i++ {
		for j := i; j > 0 && o[j].Start.Before(o[j-1].Start); j-- {
			o[j], o[j-1] = o[j-1], o[j]
		}
	}
}

// Current liefert das Fenster, in dem now liegt.
func Current(ws []protocol.Window, now time.Time, loc *time.Location) (Occurrence, bool) {
	var found Occurrence
	ok := false
	for _, o := range Occurrences(ws, now, now, loc) {
		if o.Contains(now) && (!ok || o.Start.After(found.Start)) {
			found, ok = o, true
		}
	}
	return found, ok
}

// Next liefert den Beginn des nächsten Fensters nach now (innerhalb von acht
// Tagen).
func Next(ws []protocol.Window, now time.Time, loc *time.Location) (time.Time, bool) {
	for _, o := range Occurrences(ws, now, now.Add(8*24*time.Hour), loc) {
		if o.Start.After(now) {
			return o.Start, true
		}
	}
	return time.Time{}, false
}

// State ist der gespeicherte Stand des Zeitplans.
type State struct {
	// Handled ist der Beginn des zuletzt behandelten Fensters (gelaufen oder
	// verschoben). Frühere Fenster gelten als erledigt.
	Handled time.Time `json:"handled"`
	// Deferrals zählt Verschiebungen seit dem letzten geplanten Lauf.
	Deferrals int `json:"deferrals"`
	// Since: Ab hier zählen verpasste Fenster. Gesetzt, sobald erstmals
	// Fenster bekannt sind, damit eine neue Policy keine alten Fenster
	// nachholt.
	Since time.Time `json:"since"`
}

// Decision sagt, was jetzt zu tun ist.
type Decision struct {
	Due    bool       // ein Fenster ist zu behandeln
	Kind   string     // protocol.RunKindWindow oder RunKindCatchUp
	Occ    Occurrence // das behandelte Fenster
	Defer  bool       // verschieben statt laufen
	Forced bool       // läuft trotz Anmeldung, weil oft genug verschoben
	Wait   bool       // Nachholen fällig, aber erst nach der Wartezeit
}

// Decide wertet Policy, Zustand und Zeit aus. started ist der Start des
// Agents (Wartezeit fürs Nachholen), users die Zahl angemeldeter Nutzer.
func Decide(p protocol.Policy, st State, now, started time.Time, users int, loc *time.Location) Decision {
	if len(p.Windows) == 0 {
		return Decision{}
	}
	var d Decision
	if c, ok := Current(p.Windows, now, loc); ok && c.Start.After(st.Handled) {
		d = Decision{Due: true, Kind: protocol.RunKindWindow, Occ: c}
	} else {
		from := st.Handled
		if from.Before(st.Since) {
			from = st.Since
		}
		// Verpasste Fenster: begonnen nach Handled (und nach Since), schon
		// zu Ende. Mehrere ergeben einen Lauf, behandelt wird das letzte.
		var missed *Occurrence
		for _, o := range Occurrences(p.Windows, from, now, loc) {
			if o.Start.After(st.Handled) && !o.Start.Before(st.Since) && !o.End.After(now) {
				o := o
				missed = &o
			}
		}
		if missed == nil {
			return Decision{}
		}
		d = Decision{Due: true, Kind: protocol.RunKindCatchUp, Occ: *missed}
		if now.Sub(started) < time.Duration(p.CatchUpMinutes)*time.Minute {
			d.Wait = true
			return d
		}
	}
	if p.DeferWhenUser && users > 0 {
		if st.Deferrals < p.MaxDeferrals {
			d.Defer = true
		} else {
			d.Forced = true
		}
	}
	return d
}

// InWindow meldet, ob now in einem Wartungsfenster der Policy liegt.
func InWindow(p protocol.Policy, now time.Time, loc *time.Location) bool {
	_, ok := Current(p.Windows, now, loc)
	return ok
}
