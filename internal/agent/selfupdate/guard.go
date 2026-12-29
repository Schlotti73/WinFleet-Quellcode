package selfupdate

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Service steuert den Dienst des Agents.
type Service interface {
	// Stop beendet den Dienst und wartet darauf; hängt er, wird der Prozess
	// beendet.
	Stop(ctx context.Context) error
	// Start startet den Dienst; läuft er schon, ist das kein Fehler.
	Start() error
}

// Guard ist der Wächter: die gesicherte alte Agent-Datei, gestartet als
// geplante Aufgabe. Er läuft außerhalb des Dienstes und überlebt dessen
// Neustart.
type Guard struct {
	Files Files
	Svc   Service
	// Replace legt src atomar an die Stelle von dst (Kopie neben dst, dann
	// MoveFileEx mit Durchschreiben). Ein Stromausfall hinterlässt so immer
	// eine vollständige Datei, alt oder neu.
	Replace    func(src, dst string) error
	BootTime   func() time.Time
	RemoveTask func() error
	Log        *slog.Logger
	Now        func() time.Time
	Sleep      func(context.Context, time.Duration) bool

	// Trial ist die Probezeit nach dem Tausch, BootTrial die nach einem
	// Neustart des PCs während der Probezeit (der Dienst startet verzögert).
	Trial     time.Duration
	BootTrial time.Duration
	Poll      time.Duration
}

func (g *Guard) defaults() {
	if g.Now == nil {
		g.Now = time.Now
	}
	if g.Log == nil {
		g.Log = slog.Default()
	}
	if g.Sleep == nil {
		g.Sleep = func(ctx context.Context, d time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(d):
				return true
			}
		}
	}
	if g.Trial == 0 {
		g.Trial = 5 * time.Minute
	}
	if g.BootTrial == 0 {
		g.BootTrial = 10 * time.Minute
	}
	if g.Poll == 0 {
		g.Poll = 2 * time.Second
	}
}

// Run führt den Tausch durch oder setzt die Probezeit fort.
func (g *Guard) Run(ctx context.Context) error {
	g.defaults()
	st, err := LoadState(g.Files.State)
	if err != nil {
		return fmt.Errorf("Stand unlesbar: %w", err)
	}
	if st == nil {
		g.Log.Info("Kein Update offen, Wächter endet")
		return g.RemoveTask()
	}
	var deadline time.Time
	switch st.Phase {
	case PhaseStaged:
		if ok := g.swap(ctx, st); !ok {
			return nil
		}
		deadline = st.Deadline
	case PhaseTrial:
		deadline = st.Deadline
		if bt := g.BootTime(); !bt.IsZero() && bt.After(st.SwappedAt) {
			// Neustart während der Probezeit, etwa nach einem Stromausfall:
			// Die Probezeit beginnt neu, der Dienst startet verzögert.
			deadline = g.Now().Add(g.BootTrial)
			g.Log.Warn("PC wurde während der Probezeit neu gestartet, Probezeit beginnt neu", "bis", deadline)
		}
		if err := g.Svc.Start(); err != nil {
			g.Log.Warn("Dienst starten", "err", err)
		}
	default:
		g.Log.Info("Update schon entschieden, Wächter endet", "phase", st.Phase)
		return g.RemoveTask()
	}

	g.Log.Info("Probezeit läuft", "version", st.To, "bis", deadline)
	for g.Now().Before(deadline) {
		if g.confirmed(st.To) {
			return g.success(st)
		}
		if !g.Sleep(ctx, g.Poll) {
			return ctx.Err()
		}
	}
	if g.confirmed(st.To) {
		return g.success(st)
	}
	return g.rollback(ctx, st, protocol.ErrCodeRolledBack,
		fmt.Sprintf("Version %s hat den Server nicht innerhalb der Probezeit erreicht; %s samt Laufzeitpaket %s wiederhergestellt", st.To, st.From, st.RuntimeFrom))
}

// swap beendet den Dienst und legt die neue Datei an ihren Platz. false
// heißt: Der Tausch fand nicht statt, der Stand nennt den Grund.
func (g *Guard) swap(ctx context.Context, st *State) bool {
	if err := g.Svc.Stop(ctx); err != nil {
		g.abort(st, fmt.Sprintf("Dienst ließ sich nicht beenden: %v", err))
		return false
	}
	if sum, _, err := fileSHA(g.Files.NewExe); err != nil {
		g.abort(st, fmt.Sprintf("Neue Datei nicht lesbar: %v", err))
		return false
	} else if sum != st.NewSHA256 {
		g.abort(st, "Neue Datei wurde nach der Prüfung verändert")
		return false
	}
	if err := g.Replace(g.Files.NewExe, st.Exe); err != nil {
		g.restore(st)
		g.abort(st, fmt.Sprintf("Datei nicht getauscht: %v", err))
		return false
	}
	if sum, _, err := fileSHA(st.Exe); err != nil || sum != st.NewSHA256 {
		g.restore(st)
		g.abort(st, "Getauschte Datei weicht ab")
		return false
	}
	now := g.Now().UTC()
	st.Phase, st.SwappedAt, st.Deadline = PhaseTrial, now, now.Add(g.Trial)
	if err := SaveState(g.Files.State, *st); err != nil {
		// Ohne gespeicherten Stand weiß der nächste Start nichts von der
		// Probezeit: lieber gleich zurück.
		g.restore(st)
		g.abort(st, fmt.Sprintf("Stand nicht gespeichert: %v", err))
		return false
	}
	g.Log.Info("Datei getauscht, starte neue Version", "von", st.From, "nach", st.To)
	if err := g.Svc.Start(); err != nil {
		g.Log.Warn("Neue Version startet nicht", "err", err)
	}
	return true
}

// abort: Der Tausch fand nicht statt oder wurde zurückgenommen. Die alte
// Version läuft weiter und meldet das Ergebnis.
func (g *Guard) abort(st *State, detail string) {
	g.Log.Error("Update abgebrochen", "grund", detail)
	st.Phase, st.ErrorCode, st.Detail = PhaseRolledBack, protocol.ErrCodeGuardFailed, detail
	if err := SaveState(g.Files.State, *st); err != nil {
		g.Log.Error("Stand nicht gespeichert", "err", err)
	}
	if err := g.Svc.Start(); err != nil {
		g.Log.Error("Dienst starten", "err", err)
	}
	g.RemoveTask()
}

// restore legt die gesicherte alte Datei zurück, mit drei Versuchen.
func (g *Guard) restore(st *State) bool {
	for i := range 3 {
		err := g.Replace(g.Files.PrevExe, st.Exe)
		if err == nil {
			if sum, _, err := fileSHA(st.Exe); err == nil && sum == st.PrevSHA256 {
				return true
			}
		}
		g.Log.Error("Alte Datei nicht wiederhergestellt", "versuch", i+1, "err", err)
		time.Sleep(2 * time.Second)
	}
	return false
}

func (g *Guard) rollback(ctx context.Context, st *State, code, detail string) error {
	if err := g.Svc.Stop(ctx); err != nil {
		g.Log.Error("Dienst ließ sich für den Rücksprung nicht beenden", "err", err)
	}
	// Die Bestätigung kann genau jetzt noch gekommen sein.
	if g.confirmed(st.To) {
		if err := g.Svc.Start(); err != nil {
			g.Log.Error("Dienst starten", "err", err)
		}
		return g.success(st)
	}
	if !g.restore(st) {
		// Der Stand bleibt „trial“: Der nächste Start des Wächters (spätestens
		// beim Systemstart) versucht es erneut.
		g.Svc.Start()
		return fmt.Errorf("alte Datei nicht wiederhergestellt")
	}
	st.Phase, st.ErrorCode, st.Detail = PhaseRolledBack, code, detail
	if err := SaveState(g.Files.State, *st); err != nil {
		g.Log.Error("Stand nicht gespeichert", "err", err)
	}
	g.Log.Warn("Rücksprung", "von", st.To, "nach", st.From, "grund", detail)
	if err := g.Svc.Start(); err != nil {
		g.Log.Error("Alte Version startet nicht", "err", err)
	}
	return g.RemoveTask()
}

func (g *Guard) success(st *State) error {
	st.Phase = PhaseDone
	if err := SaveState(g.Files.State, *st); err != nil {
		return err
	}
	g.Log.Info("Neue Version bestätigt, Wächter endet", "version", st.To)
	return g.RemoveTask()
}

func (g *Guard) confirmed(version string) bool {
	c, err := LoadConfirmation(g.Files.Confirm)
	return err == nil && c != nil && c.Version == version
}
