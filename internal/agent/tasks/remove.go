package tasks

import (
	"context"
	"errors"
	"fmt"

	"github.com/Schlotti73/WinFleet/internal/agent/arp"
	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Remover entfernt ein Programm nach seiner Kennung (arp.Software).
type Remover interface {
	Remove(ctx context.Context, entry string) (protocol.SoftwareRemoveData, error)
}

// measure erledigt inventory.measure (E39): Inventar erheben, Programme ohne
// Größe messen und beides zusammen melden.
func (w *Winget) measure(ctx context.Context, _ protocol.Command, _ any) jobs.Outcome {
	inv, d, err := w.Engine.MeasuredInventory(ctx)
	if err != nil {
		return inventoryFailure(err)
	}
	if err := w.Inventory.Update(inv); err != nil {
		return inventoryFailure(fmt.Errorf("Inventar ablegen: %w", err))
	}
	detail := fmt.Sprintf("%d Programme gemessen", d.Measured)
	if n := d.NoFolder + d.Skipped; n > 0 {
		detail += fmt.Sprintf(", %d nicht messbar (kein eigener Ordner bekannt)", n)
	}
	if d.TimedOut {
		detail += "; Zeitlimit erreicht, ein weiterer Klick misst den Rest"
	}
	return done(d, detail)
}

// remove erledigt software.remove (E40), ein Versuch ohne Wiederholung.
func (w *Winget) remove(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.SoftwareRemoveParams)
	if w.Remover == nil {
		return jobs.Outcome{Status: protocol.AckFailed, Error: "internal", Detail: "Entfernen nicht verfügbar"}
	}
	d, err := w.Remover.Remove(ctx, p.Entry)
	name := d.Name
	if name == "" {
		name = p.Entry
	}
	out := done(d, name+" entfernt")
	var nr *arp.ErrNotRemovable
	switch {
	case errors.As(err, &nr):
		out.Status, out.Error, out.Detail = protocol.AckFailed, protocol.ErrCodeNotRemovable, name+": "+nr.Error()
		return out // nichts geändert, das Inventar stimmt noch
	case errors.Is(err, arp.ErrTimeout):
		out.Status, out.Error, out.Detail = protocol.AckFailed, protocol.ErrCodeTimeout, name+": "+err.Error()
	case err != nil:
		out = FromRunError(err, "")
		out.Detail = name + ": " + out.Detail
		out.Data = done(d, "").Data
	case !d.Removed:
		out.Status, out.Error = protocol.AckFailed, protocol.ErrCodeStillThere
		out.Detail = fmt.Sprintf("%s: Der Deinstaller ist beendet (Code %d), das Programm steht noch in der Liste", name, d.ExitCode)
	case d.Name == "":
		out.Detail = "Das Programm war schon entfernt"
	case d.RebootRequired:
		out.Detail += "; der Deinstaller verlangt einen Neustart"
	}
	w.refreshAfterRun(ctx)
	return out
}
