// Package tasks ordnet jedem Befehl der festen Liste seine Ausführung zu:
// winget.go registriert Inventar, winget, Windows Update, Neustart und
// run.now, update.go den Befehl agent.update. Ein Befehl ohne registrierte
// Ausführung meldet not_implemented.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Func führt einen Befehl aus.
type Func func(ctx context.Context, c protocol.Command, params any) jobs.Outcome

// Dispatcher erfüllt jobs.Executor.
type Dispatcher struct {
	funcs map[protocol.Name]Func
}

// New legt einen leeren Verteiler an.
func New() *Dispatcher { return &Dispatcher{funcs: map[protocol.Name]Func{}} }

// Handle registriert die Ausführung eines Befehls aus der festen Liste.
func (d *Dispatcher) Handle(n protocol.Name, f Func) {
	if !protocol.Known(n) {
		panic(fmt.Sprintf("tasks: %q steht nicht in der Befehlsliste", n))
	}
	d.funcs[n] = f
}

// Execute erfüllt jobs.Executor.
func (d *Dispatcher) Execute(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
	f, ok := d.funcs[c.Name]
	if !ok {
		return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeNotImplemented,
			Detail: fmt.Sprintf("%s ist in dieser Agent-Version noch nicht umgesetzt", c.Name)}
	}
	return f(ctx, c, params)
}

// FromRunError übersetzt einen Fehler des Runners in ein Ergebnis.
func FromRunError(err error, stderr string) jobs.Outcome {
	out := jobs.Outcome{Status: protocol.AckFailed, Detail: err.Error()}
	var se *runner.ScriptError
	switch {
	case errors.Is(err, runner.ErrIntegrity):
		out.Error = protocol.ErrCodeIntegrity
	case errors.Is(err, runner.ErrTimeout):
		out.Error = protocol.ErrCodeTimeout
	case errors.As(err, &se):
		out.Error = protocol.ErrCodeScript
	default:
		out.Error = "internal"
	}
	if stderr != "" && out.Error != protocol.ErrCodeIntegrity {
		out.Detail += " | " + tail(stderr, 800)
	}
	return out
}

func tail(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n:])
}

// DefaultTimeout gilt pro Skriptaufruf (E12: 30 Minuten pro Paket).
const DefaultTimeout = 30 * time.Minute
