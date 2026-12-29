package backuprepo

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

var berlin, _ = time.LoadLocation("Europe/Berlin")

func at(day, hh, mm int) time.Time { return time.Date(2026, 12, day, hh, mm, 0, 0, berlin) }

func TestSlot(t *testing.T) {
	s := Schedule{At: "03:00", Keep: 14}
	if got := s.Slot(at(20, 9, 0), berlin); !got.Equal(at(20, 3, 0)) {
		t.Fatalf("nach 03:00: %v", got)
	}
	if got := s.Slot(at(20, 2, 59), berlin); !got.Equal(at(19, 3, 0)) {
		t.Fatalf("vor 03:00: %v", got)
	}
}

func TestDue(t *testing.T) {
	day, week := Every[TaskCleanup], Every[TaskSample]
	slot := at(20, 3, 0)
	cases := []struct {
		name  string
		ts    TaskState
		every time.Duration
		now   time.Time
		want  bool
	}{
		{"nie gelaufen", TaskState{}, day, at(20, 3, 1), true},
		{"gestern erfolgreich", TaskState{Attempt: at(19, 3, 5), Success: at(19, 3, 5)}, day, at(20, 3, 1), true},
		{"heute erfolgreich", TaskState{Attempt: at(20, 3, 5), Success: at(20, 3, 5)}, day, at(20, 9, 0), false},
		{"Server war aus, nachholen", TaskState{Attempt: at(18, 3, 5), Success: at(18, 3, 5)}, day, at(20, 11, 0), true},
		{"Fehlschlag vor 10 Minuten", TaskState{Attempt: at(20, 3, 5), Success: at(19, 3, 5)}, day, at(20, 3, 15), false},
		{"Fehlschlag vor einer Stunde", TaskState{Attempt: at(20, 3, 5), Success: at(19, 3, 5)}, day, at(20, 4, 5), true},
		{"Woche: vor 6 Tagen", TaskState{Attempt: at(14, 3, 5), Success: at(14, 3, 5)}, week, at(20, 3, 1), false},
		{"Woche: vor 7 Tagen", TaskState{Attempt: at(13, 3, 5), Success: at(13, 3, 5)}, week, at(20, 3, 1), true},
	}
	for _, c := range cases {
		if got := Due(c.ts, c.every, slot, c.now); got != c.want {
			t.Errorf("%s: %v, erwartet %v", c.name, got, c.want)
		}
	}
}

func TestScheduleFile(t *testing.T) {
	data := t.TempDir()
	s, err := LoadSchedule(data)
	must(t, err)
	if s.At != DefaultAt || s.Keep != DefaultKeep || s.WfbakDir != "" {
		t.Fatalf("Vorgaben %+v", s)
	}
	if SaveSchedule(data, Schedule{At: "25:00", Keep: 3}) == nil || SaveSchedule(data, Schedule{At: "03:00", Keep: 0}) == nil {
		t.Fatal("ungültiger Zeitplan angenommen")
	}
	must(t, SaveSchedule(data, Schedule{At: "04:30", Keep: 7, WfbakDir: `E:\Sicherung`}))
	got, err := LoadSchedule(data)
	must(t, err)
	if got != (Schedule{At: "04:30", Keep: 7, WfbakDir: `E:\Sicherung`}) {
		t.Fatalf("gelesen %+v", got)
	}
	state := map[string]TaskState{TaskWfbak: {Attempt: now, Success: now, Detail: "ok"}}
	must(t, SaveState(data, state))
	back, err := LoadState(data)
	must(t, err)
	if !back[TaskWfbak].Success.Equal(now) {
		t.Fatalf("Stand %+v", back)
	}
}

func TestPruneWfbak(t *testing.T) {
	dir := t.TempDir()
	var names []string
	for i := range 5 {
		n := WfbakName(at(10+i, 3, 0))
		names = append(names, n)
		must(t, os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600))
	}
	must(t, os.WriteFile(filepath.Join(dir, "von-hand.wfbak"), []byte("x"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "winfleet-20261201-030000.wfbak.part"), []byte("x"), 0o600))
	removed, err := PruneWfbak(dir, 3)
	must(t, err)
	if !slices.Equal(removed, names[:2]) {
		t.Fatalf("gelöscht %v", removed)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 5 {
		t.Fatalf("%d Dateien übrig", len(left))
	}
}

func TestCheckWfbakTarget(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	other := filepath.Join(t.TempDir(), "wfbak")
	// Im Test liegt alles auf einem Volume.
	if err := CheckWfbakTarget(data, other); err == nil {
		t.Fatal("Ziel auf dem Datenträger des Datenordners angenommen")
	}
	old := volumeOf
	t.Cleanup(func() { volumeOf = old })
	volumeOf = func(path string) (string, error) {
		switch {
		case inside(repoPath, path) || inside(filepath.Join(filepath.Dir(repoPath), "neben-repo"), path):
			return "repo", nil
		case inside(data, path):
			return "daten", nil
		}
		return "anderes", nil
	}
	if err := CheckWfbakTarget(data, other); err != nil {
		t.Fatal(err)
	}
	if err := CheckWfbakTarget(data, filepath.Join(filepath.Dir(repoPath), "neben-repo")); err == nil {
		t.Fatal("Ziel auf dem Volume des Repositorys angenommen")
	}
	if err := CheckWfbakTarget(data, filepath.Join(data, "x")); err == nil {
		t.Fatal("Ziel im Datenordner angenommen")
	}
}

func TestLock(t *testing.T) {
	data := t.TempDir()
	unlock, err := Lock(data)
	must(t, err)
	if _, err := Lock(data); err != ErrBusy {
		t.Fatalf("zweite Sperre: %v", err)
	}
	unlock()
	unlock, err = Lock(data)
	must(t, err)
	unlock()
}
