package backupsvc

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Ausnahme von Defender während einer Sicherung (E37).
//
// Der Echtzeitschutz prüft jede Datei, die der Lauf öffnet, und bremst damit
// das Lesen. Bei der ersten Sicherung trägt der Dienst deshalb immer seine
// eigene Datei als Prozess-Ausnahme ein, bei späteren nur, wenn die
// Einstellung es verlangt. Nach dem Lauf muss sie weg, auch nach einem Absturz:
// Der Vermerk exclusionFile steht auf der Platte, bevor Defender sie bekommt.
// Eine Ausnahme ohne Vermerk hat jemand anderes gesetzt; sie bleibt.

// Defender ändert die Prozess-Ausnahme (defender.Exclusions). Bis Release
// wartet jedes andere Skript des Agents.
type Defender interface {
	Check(ctx context.Context, process string) (scanning, present bool, err error)
	Add(ctx context.Context, process string) error
	Remove(ctx context.Context, process string) error
	Release()
}

const exclusionFile = "defender.json"

// exclusionNote ist eine Ausnahme, die der Dienst gesetzt hat und wieder
// entfernen muss.
type exclusionNote struct {
	Process string    `json:"process"`
	Since   time.Time `json:"since"`
}

const (
	// DefaultExclusionEvery: So oft versucht der Lauf die Ausnahme erneut,
	// solange ein anderes Skript läuft, und sieht nach der Policy.
	DefaultExclusionEvery = time.Minute
	// exclusionStop ist die Zeit zum Entfernen, wenn der Dienst endet; er hat
	// insgesamt 25 Sekunden.
	exclusionStop = 12 * time.Second
	// exclusionBusy: So lange wartet das Entfernen am Ende eines Laufs auf
	// ein anderes Skript. Danach versucht es tidyExclusion weiter.
	exclusionBusy     = 5 * time.Second
	exclusionMaxRetry = 6 * time.Hour
)

func (s *Service) loadExclusion() error {
	b, err := os.ReadFile(filepath.Join(s.State, exclusionFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var n exclusionNote
	if err := json.Unmarshal(b, &n); err != nil || n.Process == "" {
		// Lieber versuchen, die eigene Datei zu entfernen, als sie
		// ausgenommen zu lassen.
		s.Log.Error("Vermerk der Defender-Ausnahme unlesbar, entferne die für diese Datei", "err", err)
		n = exclusionNote{Process: s.Exe}
	}
	if n.Process != "" {
		s.excluded = &n
	}
	return nil
}

func (s *Service) dropExclusionNote() {
	s.excluded = nil
	if err := os.Remove(filepath.Join(s.State, exclusionFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.Log.Warn("Vermerk der Defender-Ausnahme nicht gelöscht", "err", err)
	}
}

// wantExclusion: Die Policy sieht die Ausnahme für diesen Lauf vor. first: Der
// PC hat noch keinen Stand.
func (s *Service) wantExclusion(first bool) bool {
	p, ok := s.Policy()
	return ok && (p.DefenderExclusion == protocol.DefenderAlways || first && p.DefenderExclusion == protocol.DefenderFirst)
}

// holdExclusion hält die Ausnahme während eines Laufs, solange die Policy sie
// vorsieht. set erfährt jede Änderung. stop entfernt sie und kehrt
// erst danach zurück. Nichts davon hält den Lauf auf.
func (s *Service) holdExclusion(ctx context.Context, first bool, set func(bool), log *slog.Logger) (stop func()) {
	if s.OpenDefender == nil || s.Exe == "" {
		return func() {}
	}
	every := s.ExclusionEvery
	if every <= 0 {
		every = DefaultExclusionEvery
	}
	hctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		on, settled := false, false // settled: kein weiterer Versuch
		for {
			switch want := s.wantExclusion(first); {
			case want && !on && !settled:
				if on, settled = s.addExclusion(hctx, log); on {
					set(true)
				}
			case !want:
				settled = false
				if on && s.removeExclusion(hctx, exclusionBusy) {
					on = false
					set(false)
				}
			}
			select {
			case <-hctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
		s.removeExclusion(ctx, exclusionBusy)
	}
}

// addExclusion trägt die Ausnahme ein. on: Sie gilt und ist unsere. settled:
// Ein weiterer Versuch in diesem Lauf brächte nichts.
func (s *Service) addExclusion(ctx context.Context, log *slog.Logger) (on, settled bool) {
	d, err := s.OpenDefender()
	if errors.Is(err, runner.ErrBusy) {
		return false, false
	}
	if err != nil {
		log.Warn("Defender-Ausnahme nicht gesetzt, die Sicherung läuft ohne", "err", err)
		return false, true
	}
	defer d.Release()
	scanning, present, err := d.Check(ctx, s.Exe)
	switch {
	case ctx.Err() != nil:
		return false, true
	case err != nil:
		log.Warn("Defender-Ausnahme nicht gesetzt, die Sicherung läuft ohne", "err", err)
		return false, true
	case s.excluded != nil && !strings.EqualFold(s.excluded.Process, s.Exe):
		// Rest für einen alten Pfad: Der Vermerk darf nicht verloren gehen.
		return false, true
	case s.excluded != nil && present:
		return true, true // Rest eines früheren Laufs, also unsere
	case present:
		log.Info("Defender-Ausnahme für den Agent gibt es schon, sie bleibt unverändert")
		return false, true
	case !scanning:
		log.Info("Keine Defender-Ausnahme nötig, der Echtzeitschutz von Defender ist nicht aktiv")
		return false, true
	}
	n := &exclusionNote{Process: s.Exe, Since: s.Now().UTC()}
	b, err := json.Marshal(n)
	if err == nil {
		err = writeAtomic(filepath.Join(s.State, exclusionFile), b)
	}
	if err != nil {
		// Ohne den Vermerk bliebe sie nach einem Absturz stehen.
		log.Warn("Defender-Ausnahme nicht gesetzt, Vermerk nicht gespeichert", "err", err)
		return false, true
	}
	s.excluded = n
	if err := d.Add(ctx, s.Exe); err != nil {
		if ctx.Err() == nil {
			log.Warn("Defender-Ausnahme nicht gesetzt, die Sicherung läuft ohne", "err", err)
		}
		// Vielleicht steht sie doch da.
		s.removeWith(ctx, d)
		return false, true
	}
	log.Info("Defender-Ausnahme für diese Sicherung gesetzt", "datei", s.Exe)
	s.Main.Info("Defender-Ausnahme für diese Sicherung gesetzt", "datei", s.Exe)
	return true, true
}

// removeExclusion entfernt die eigene Ausnahme, auch wenn der Dienst gerade
// endet. Es wartet höchstens busy auf ein anderes Skript. done: Es steht
// keine eigene mehr da.
func (s *Service) removeExclusion(ctx context.Context, busy time.Duration) (done bool) {
	if s.excluded == nil {
		return true
	}
	if s.OpenDefender == nil {
		return false
	}
	end := time.Now().Add(busy)
	for {
		d, err := s.OpenDefender()
		if err == nil {
			defer d.Release()
			return s.removeWith(ctx, d)
		}
		if !errors.Is(err, runner.ErrBusy) {
			s.exclusionLeft(err)
			return false
		}
		if !time.Now().Before(end) {
			return false // tidyExclusion versucht es in der nächsten Runde
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (s *Service) removeWith(ctx context.Context, d Defender) bool {
	c, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(exclusionStop, cancel) })
	defer stop()
	if err := d.Remove(c, s.excluded.Process); err != nil {
		s.exclusionLeft(err)
		return false
	}
	s.Log.Info("Defender-Ausnahme entfernt", "datei", s.excluded.Process)
	s.Main.Info("Defender-Ausnahme entfernt", "datei", s.excluded.Process)
	s.dropExclusionNote()
	s.exclusionWait = 0
	return true
}

// exclusionLeft plant den nächsten Versuch, mit wachsendem Abstand.
func (s *Service) exclusionLeft(err error) {
	s.exclusionWait = min(max(2*s.exclusionWait, s.Retry), exclusionMaxRetry)
	s.nextExclusion = s.Now().Add(s.exclusionWait)
	s.Log.Error("Defender-Ausnahme nicht entfernt, neuer Versuch folgt", "datei", s.excluded.Process, "in", s.exclusionWait, "err", err)
	s.Main.Error("Defender-Ausnahme nicht entfernt, neuer Versuch folgt", "datei", s.excluded.Process, "in", s.exclusionWait, "err", err)
}

// tidyExclusion entfernt, was ein abgebrochener Lauf übrig ließ, beim Start
// des Dienstes und danach mit Abstand, auch ohne Sicherungs-Policy.
func (s *Service) tidyExclusion(ctx context.Context) {
	if s.excluded == nil || s.Now().Before(s.nextExclusion) {
		return
	}
	s.removeExclusion(ctx, 0)
}

// ClearExclusion entfernt beim Deinstallieren eine übrige Ausnahme. Der
// Dienst ist dann beendet. open wird nur gerufen, wenn es einen Vermerk gibt.
func ClearExclusion(ctx context.Context, state, exe string, log *slog.Logger, open func() (Defender, error)) error {
	s := &Service{State: state, Exe: exe, Log: log, Main: slog.New(slog.DiscardHandler), Now: time.Now, Retry: DefaultRetry, OpenDefender: open}
	if err := s.loadExclusion(); err != nil {
		return err
	}
	if !s.removeExclusion(ctx, exclusionBusy) {
		return errors.New("Defender-Ausnahme nicht entfernt: " + s.excluded.Process)
	}
	return nil
}
