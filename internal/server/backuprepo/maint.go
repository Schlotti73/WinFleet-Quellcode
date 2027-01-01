package backuprepo

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// Wartung durch den Dienst (I8, S10, S11): täglich die .wfbak und das
// Aufräumen, wöchentlich die Stichprobe, monatlich die Struktur. Zeitplan
// und Stand liegen im Datenordner; die .wfbak nimmt den Zeitplan mit, den
// Stand nicht. Die Passphrase wird nach einem Restore neu gesetzt.
const (
	ScheduleFile = "backup/schedule.json"
	StateFile    = "backup/maintenance.json"
)

// Vorgaben.
const (
	DefaultAt   = "03:00" // nach dem Sicherungsfenster 22:00–02:00
	DefaultKeep = 14
	RetryAfter  = time.Hour // nach einem Fehlschlag
)

// Aufgaben der Wartung und ihr Abstand.
const (
	TaskWfbak     = "wfbak"
	TaskCleanup   = "cleanup"
	TaskSample    = "sample"
	TaskStructure = "structure"
	TaskDisks     = "disks" // Zustand der Festplatten (E49), ohne Repository
)

// Every ist der Abstand je Aufgabe.
var Every = map[string]time.Duration{
	TaskWfbak:     24 * time.Hour,
	TaskCleanup:   24 * time.Hour,
	TaskSample:    7 * 24 * time.Hour,
	TaskStructure: 30 * 24 * time.Hour,
	TaskDisks:     24 * time.Hour,
}

// Schedule ist der Zeitplan (backup-schedule).
type Schedule struct {
	At       string `json:"at"`                  // Uhrzeit der Wartung, Ortszeit des Servers
	WfbakDir string `json:"wfbak_dir,omitempty"` // Ziel der täglichen .wfbak, leer heißt aus
	Keep     int    `json:"keep"`                // so viele .wfbak bleiben
}

// LoadSchedule liest den Zeitplan, ohne Datei die Vorgaben.
func LoadSchedule(data string) (Schedule, error) {
	s := Schedule{At: DefaultAt, Keep: DefaultKeep}
	b, err := os.ReadFile(p(data, ScheduleFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", ScheduleFile, err)
	}
	return s, s.Validate()
}

// Validate prüft Uhrzeit und Aufbewahrung.
func (s Schedule) Validate() error {
	if _, err := time.Parse("15:04", s.At); err != nil {
		return fmt.Errorf("Uhrzeit %q: erwartet HH:MM", s.At)
	}
	if s.Keep < 1 || s.Keep > 365 {
		return errors.New("Aufbewahrung der .wfbak: 1 bis 365")
	}
	return nil
}

// SaveSchedule schreibt den Zeitplan.
func SaveSchedule(data string, s Schedule) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p(data, ScheduleFile), append(b, '\n'))
}

// Slot ist der letzte Termin der Wartung bis now: heute um At, vor dieser
// Uhrzeit gestern.
func (s Schedule) Slot(now time.Time, loc *time.Location) time.Time {
	t, _ := time.Parse("15:04", s.At)
	n := now.In(loc)
	slot := time.Date(n.Year(), n.Month(), n.Day(), t.Hour(), t.Minute(), 0, 0, loc)
	if n.Before(slot) {
		slot = slot.AddDate(0, 0, -1)
	}
	return slot
}

// TaskState ist der Stand einer Aufgabe.
type TaskState struct {
	Attempt time.Time `json:"attempt"`
	Success time.Time `json:"success"`
	Error   string    `json:"error,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	Failing time.Time `json:"failing,omitzero"` // erster Fehlschlag seit dem letzten Erfolg
}

// Record trägt einen Versuch ein.
func (ts *TaskState) Record(now time.Time, detail string, err error) {
	ts.Attempt, ts.Detail = now, detail
	if err != nil {
		ts.Error = err.Error()
		if ts.Failing.IsZero() {
			ts.Failing = now
		}
		return
	}
	ts.Error, ts.Success, ts.Failing = "", now, time.Time{}
}

// LoadState liest den Stand der Wartung.
func LoadState(data string) (map[string]TaskState, error) {
	out := map[string]TaskState{}
	b, err := os.ReadFile(p(data, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]TaskState{}, fmt.Errorf("%s: %w", StateFile, err)
	}
	return out, nil
}

// SaveState schreibt den Stand der Wartung.
func SaveState(data string, st map[string]TaskState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p(data, StateFile), append(b, '\n'))
}

// Due meldet, ob eine Aufgabe fällig ist: Der letzte Erfolg liegt vor dem
// Termin, der ihren Abstand abschließt, und ein Fehlschlag ist mindestens
// RetryAfter her. Ein verpasster Termin, etwa weil der Server aus war,
// wird so beim nächsten Blick nachgeholt.
func Due(ts TaskState, every time.Duration, slot, now time.Time) bool {
	if !ts.Success.IsZero() && !ts.Success.Before(slot.Add(24*time.Hour-every)) {
		return false
	}
	return ts.Attempt.IsZero() || ts.Attempt.Before(slot) || now.Sub(ts.Attempt) >= RetryAfter
}

// CheckWfbakTarget prüft das Ziel einer .wfbak (I3): nicht auf dem Volume
// des Repositorys und nicht auf dem Volume des Datenordners, verglichen
// über die Volume-GUID.
func CheckWfbakTarget(data, dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if inside(data, abs) {
		return errors.New("das Ziel der .wfbak darf nicht im Datenordner liegen")
	}
	vol, err := volumeOf(abs)
	if err != nil {
		return fmt.Errorf("Volume des Ziels: %w", err)
	}
	if dv, err := volumeOf(data); err == nil && dv == vol {
		return errors.New("die .wfbak darf nicht auf dem Datenträger des Datenordners liegen: fällt er aus, ist beides weg (I3)")
	}
	if c, err := LoadConfig(data); err == nil {
		if rv, err := volumeOf(c.Path); err == nil && rv == vol {
			return errors.New("die .wfbak darf nicht auf dem Volume des Repositorys liegen: sie enthält dessen Schlüssel (I3)")
		}
	}
	return nil
}

var wfbakName = regexp.MustCompile(`^winfleet-\d{8}-\d{6}\.wfbak$`)

// WfbakName ist der Dateiname der täglichen .wfbak.
func WfbakName(now time.Time) string {
	return "winfleet-" + now.Format("20060102-150405") + ".wfbak"
}

// PruneWfbak löscht im Ziel die ältesten täglichen .wfbak über keep hinaus.
// Andere Dateien, auch von Hand erstellte .wfbak, bleiben.
func PruneWfbak(dir string, keep int) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && wfbakName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names) // der Name enthält Datum und Uhrzeit
	var removed []string
	for len(names) > keep {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return removed, err
		}
		removed = append(removed, names[0])
		names = names[1:]
	}
	return removed, nil
}
