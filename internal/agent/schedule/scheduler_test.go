package schedule

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestSchedulerEnqueuesOncePerWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schedule.json")
	now := at(2026, 11, 26, 12, 0)
	users := 0
	var runs []protocol.ScheduleInfo
	newSched := func() *Scheduler {
		s := &Scheduler{Path: path, Policy: func() protocol.Policy { return pol(tueThu) },
			Users:   func() (int, error) { return users, nil },
			Enqueue: func(_ []protocol.Part, i protocol.ScheduleInfo) error { runs = append(runs, i); return nil },
			Now:     func() time.Time { return now }, Loc: berlin}
		if err := s.Open(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := newSched()
	s.Tick() // setzt Since
	now = at(2026, 11, 26, 19, 1)
	s.Tick()
	s.Tick()
	if len(runs) != 1 || runs[0].Kind != protocol.RunKindWindow || !runs[0].InWindow {
		t.Fatalf("%+v", runs)
	}
	// Neustart des Agents im selben Fenster: kein zweiter Lauf.
	s = newSched()
	s.Tick()
	if len(runs) != 1 {
		t.Errorf("nach Neustart erneut: %+v", runs)
	}

	// Dienstag angemeldet: dreimal verschieben (je Fenster einmal), dann laufen.
	users = 1
	for _, day := range []int{1, 3, 8} { // Di 1.12., Do 3.12., Di 8.12.
		now = at(2026, 12, day, 19, 10)
		s.Tick()
	}
	if len(runs) != 1 {
		t.Fatalf("trotz Anmeldung gelaufen: %+v", runs)
	}
	if d, _ := s.Status(); d != 3 {
		t.Errorf("%d Verschiebungen", d)
	}
	now = at(2026, 12, 10, 19, 10)
	s.Tick()
	if len(runs) != 2 || !runs[1].ForcedRun || runs[1].Deferrals != 3 {
		t.Fatalf("vierter Anlauf: %+v", runs)
	}
	if d, next := s.Status(); d != 0 || !next.Equal(at(2026, 12, 15, 19, 0)) {
		t.Errorf("nach dem Lauf: %d %v", d, next)
	}

	// Ausgeschaltet über zwei Fenster, dann Start: einmal nachholen.
	users = 0
	now = at(2026, 12, 18, 9, 0)
	s = newSched()
	s.Tick()
	now = now.Add(11 * time.Minute)
	s.Tick()
	s.Tick()
	if len(runs) != 3 || runs[2].Kind != protocol.RunKindCatchUp || runs[2].InWindow {
		t.Fatalf("Nachholen: %+v", runs)
	}

	// Scheitert das Einreihen, gilt das Fenster trotzdem als behandelt.
	s.Enqueue = func([]protocol.Part, protocol.ScheduleInfo) error { return errors.New("voll") }
	now = at(2026, 12, 22, 19, 5)
	s.Tick()
	s.Enqueue = func(_ []protocol.Part, i protocol.ScheduleInfo) error { runs = append(runs, i); return nil }
	s.Tick()
	if len(runs) != 3 {
		t.Errorf("doppelter Versuch: %+v", runs)
	}
}

func TestSchedulerUnknownUsersDefers(t *testing.T) {
	now := at(2026, 11, 26, 19, 5)
	var runs int
	s := &Scheduler{Path: filepath.Join(t.TempDir(), "s.json"), Policy: func() protocol.Policy { return pol(tueThu) },
		Users:   func() (int, error) { return 0, errors.New("WTS kaputt") },
		Enqueue: func([]protocol.Part, protocol.ScheduleInfo) error { runs++; return nil },
		Now:     func() time.Time { return now }, Loc: berlin}
	s.Open()
	s.Tick()
	if runs != 0 {
		t.Error("bei unklarer Anmeldung gelaufen")
	}
}
