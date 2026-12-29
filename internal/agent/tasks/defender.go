package tasks

import (
	"context"
	"errors"
	"fmt"

	"github.com/Schlotti73/WinFleet/internal/agent/defender"
	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RegisterDefender verbindet defender.update mit der Defender-Prüfung (E20):
// sofort aktualisieren, auch bei frischen Definitionen und außerhalb des
// Wartungsfensters, und den Stand vorher und nachher melden.
func RegisterDefender(d *Dispatcher, e *defender.Engine) {
	d.Handle(protocol.CmdDefenderUpdate, func(ctx context.Context, _ protocol.Command, _ any) jobs.Outcome {
		before, after, err := e.Update(ctx)
		data := protocol.DefenderUpdateData{Before: before, After: after}
		var ue *defender.UpdateError
		var re *defender.RunError
		switch {
		case errors.As(err, &ue):
			out := done(data, ue.Error())
			out.Status, out.Error = protocol.AckFailed, protocol.ErrCodeDefenderUpdateFailed
			return out
		case errors.Is(err, defender.ErrUnreadable):
			out := done(data, "Defender antwortet gerade nicht, der Agent prüft ihn später erneut")
			out.Status, out.Error = protocol.AckFailed, protocol.ErrCodeDefenderMissing
			return out
		case errors.As(err, &re):
			return FromRunError(re.Err, re.Stderr)
		case err != nil:
			return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeScript, Detail: err.Error()}
		case !after.Present:
			out := done(data, "Defender ist auf diesem PC nicht abfragbar")
			out.Status, out.Error = protocol.AckFailed, protocol.ErrCodeDefenderMissing
			return out
		}
		detail := fmt.Sprintf("Definitionen %s, vorher %s", after.SignatureVersion, before.SignatureVersion)
		if !after.Active() {
			detail += fmt.Sprintf("; Defender ist nicht der aktive Virenschutz (Modus %s)", after.Mode)
		}
		return done(data, detail)
	})
}
