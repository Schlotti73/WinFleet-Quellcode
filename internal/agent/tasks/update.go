package tasks

import (
	"context"
	"errors"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/selfupdate"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RegisterUpdate verbindet agent.update mit dem Updater. Gelingt die
// Vorbereitung, verlässt der Auftrag die Warteschlange ohne Ergebnis: Der
// Wächter tauscht gleich die Datei, und das Ergebnis entsteht aus dem
// Stand des Updates, auch nach einem Rücksprung oder Stromausfall.
//
// pause hält vorher eine laufende Sicherung an (I7): Sie wartet höchstens
// 30 Minuten und hält den Lauf danach an; resume hebt die Pause auf, wenn
// das Update nicht zustande kommt. Nil ohne Sicherung.
func RegisterUpdate(d *Dispatcher, u *selfupdate.Updater, pause func(context.Context) (resume func())) {
	d.Handle(protocol.CmdAgentUpdate, func(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
		p := params.(*protocol.AgentUpdateParams)
		resume := func() {}
		if pause != nil {
			resume = pause(ctx)
		}
		if err := u.Prepare(ctx, c.ID, p.Version); err != nil {
			resume()
			if errors.Is(err, context.Canceled) {
				return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeInterrupted, Detail: "Agent wurde beendet"}
			}
			return jobs.Outcome{Status: protocol.AckFailed, Error: selfupdate.Code(err), Detail: err.Error()}
		}
		return jobs.Outcome{Detached: true}
	})
}
