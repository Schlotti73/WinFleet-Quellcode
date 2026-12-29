package backuprepo

import (
	"sync"
	"time"
)

// Schritte der Wartung neben den Aufgaben: davor öffnet der Dienst den
// Index, danach berechnet er die Kennzahlen neu.
const (
	StepOpen   = "open"
	StepHealth = "health"
)

// Activity ist die laufende Wartung des Repositorys im Dienst. Solange
// beginnt keine Sicherung, und das Webinterface liest keine Stände.
type Activity struct {
	Step  string    // Aufgabe (TaskCleanup …) oder StepOpen, StepHealth
	Began time.Time // Beginn der ganzen Wartung
}

// Tracker hält die laufende Wartung für die Anzeige im Speicher; nach einem
// Neustart läuft keine. Befehle auf der Kommandozeile stehen nicht darin.
// An der Sperrdatei lässt sich das nicht ablesen: Auch Sicherungen halten
// sie, und schon eine Probe könnte eine Sicherung abweisen.
// Ein nil-Tracker tut nichts.
type Tracker struct {
	// Changed meldet jeden neuen Schritt, etwa an offene Seiten; oder nil.
	Changed func()

	mu  sync.Mutex
	cur Activity
}

// Begin trägt den Schritt ein, mit dem die Wartung jetzt weitermacht.
func (t *Tracker) Begin(step string, now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.cur.Step == "" {
		t.cur.Began = now
	}
	t.cur.Step = step
	t.mu.Unlock()
	t.changed()
}

// End trägt das Ende der Wartung ein.
func (t *Tracker) End() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.cur = Activity{}
	t.mu.Unlock()
	t.changed()
}

// Get liefert die laufende Wartung, false: keine.
func (t *Tracker) Get() (Activity, bool) {
	if t == nil {
		return Activity{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur, t.cur.Step != ""
}

func (t *Tracker) changed() {
	if t.Changed != nil {
		t.Changed()
	}
}
