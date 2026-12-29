package defender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
)

// exclusionTimeout gilt für eine Abfrage oder Änderung der Ausnahmen.
const exclusionTimeout = time.Minute

// Exclusions liest und ändert die Prozess-Ausnahme für die Datei des Agents
// (E37). Das Skript lehnt jede andere Datei ab.
type Exclusions struct {
	Scripter
	Done func()
}

// Release gibt den Worker wieder frei.
func (x Exclusions) Release() {
	if x.Done != nil {
		x.Done()
	}
}

func (x Exclusions) run(ctx context.Context, action, process string) (scriptOut, error) {
	var out scriptOut
	r, err := x.Run(ctx, ps.Defender, map[string]string{"action": action, "process": process}, exclusionTimeout)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		return out, fmt.Errorf("Ausgabe von defender.ps1 unlesbar: %w", err)
	}
	if out.Exclusion == nil {
		return out, errors.New("Ausgabe von defender.ps1 ohne Ausnahme")
	}
	return out, nil
}

// Check meldet, ob Defender gerade mit Echtzeitschutz prüft und ob die
// Ausnahme schon eingetragen ist.
func (x Exclusions) Check(ctx context.Context, process string) (scanning, present bool, err error) {
	out, err := x.run(ctx, "excluded", process)
	if err != nil {
		return false, false, err
	}
	s := out.Status
	if s.Unreadable {
		return false, false, ErrUnreadable
	}
	return s.Present && s.AntivirusEnabled && s.RealTime, out.Exclusion.Present, nil
}

// Add trägt die Ausnahme ein.
func (x Exclusions) Add(ctx context.Context, process string) error {
	out, err := x.run(ctx, "exclude", process)
	if err == nil && !out.Exclusion.Present {
		err = errors.New("Ausnahme fehlt nach dem Eintragen")
	}
	return err
}

// Remove entfernt die Ausnahme; fehlt sie schon, ist das kein Fehler.
func (x Exclusions) Remove(ctx context.Context, process string) error {
	out, err := x.run(ctx, "unexclude", process)
	if err == nil && out.Exclusion.Present {
		err = errors.New("Ausnahme steht nach dem Entfernen noch da")
	}
	return err
}
