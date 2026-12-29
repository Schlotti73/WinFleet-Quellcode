package schedule

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Scheduler prüft regelmäßig, ob ein geplanter Lauf fällig ist, und reiht
// ihn ein. Der Zustand (state\schedule.json) wird gespeichert, bevor der
// Lauf eingereiht wird: Ein Absturz dazwischen kostet höchstens einen Lauf,
// startet aber keinen doppelt.
type Scheduler struct {
	Path    string
	Policy  func() protocol.Policy
	Users   func() (int, error)
	Enqueue func(parts []protocol.Part, info protocol.ScheduleInfo) error
	Log     *slog.Logger
	Now     func() time.Time
	Loc     *time.Location
	Every   time.Duration

	mu      sync.Mutex
	st      State
	started time.Time
}

// Open lädt den Zustand. Fehlt er oder ist er unlesbar, beginnt die Zählung
// jetzt (kein Nachholen alter Fenster).
func (s *Scheduler) Open() error {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Loc == nil {
		s.Loc = time.Local
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.Every == 0 {
		s.Every = 30 * time.Second
	}
	s.started = s.Now()
	b, err := os.ReadFile(s.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		s.Log.Error("Zustand des Zeitplans unlesbar, beginne neu", "err", err)
		s.st = State{}
	}
	return nil
}

func (s *Scheduler) save() error {
	b, err := json.Marshal(s.st)
	if err != nil {
		return err
	}
	return writeAtomic(s.Path, b)
}

// Status liefert die Verschiebungen und das nächste Fenster für den
// Heartbeat.
func (s *Scheduler) Status() (deferrals int, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, _ = Next(s.Policy().Windows, s.Now(), s.Loc)
	return s.st.Deferrals, next
}

// Run prüft bis ctx endet.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(s.Every)
	defer t.Stop()
	for {
		s.Tick()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick prüft einmal.
func (s *Scheduler) Tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.Policy()
	now := s.Now()
	if len(p.Windows) == 0 {
		return
	}
	if s.st.Since.IsZero() {
		s.st.Since = now
		if err := s.save(); err != nil {
			s.Log.Error("Zeitplan speichern", "err", err)
		}
	}
	users, err := s.Users()
	if err != nil {
		// Unklar, ob jemand angemeldet ist: zurückhaltend annehmen, ja.
		s.Log.Warn("Angemeldete Nutzer nicht ermittelbar, nehme an: jemand angemeldet", "err", err)
		users = 1
	}
	d := Decide(p, s.st, now, s.started, users, s.Loc)
	if !d.Due || d.Wait {
		return
	}
	prev := s.st
	s.st.Handled = d.Occ.Start
	if d.Defer {
		s.st.Deferrals++
		if err := s.save(); err != nil {
			s.st = prev
			s.Log.Error("Zeitplan speichern", "err", err)
			return
		}
		s.Log.Info("Geplanter Lauf verschoben, Nutzer angemeldet", "fenster", d.Occ.Start, "verschiebung", s.st.Deferrals, "höchstens", p.MaxDeferrals)
		return
	}
	info := protocol.ScheduleInfo{Kind: d.Kind, Window: d.Occ.Start.UTC(), InWindow: d.Kind == protocol.RunKindWindow,
		Deferrals: prev.Deferrals, ForcedRun: d.Forced}
	s.st.Deferrals = 0
	if err := s.save(); err != nil {
		s.st = prev
		s.Log.Error("Zeitplan speichern", "err", err)
		return
	}
	if err := s.Enqueue(p.Parts, info); err != nil {
		// Zustand bleibt: lieber ein Lauf zu wenig als einer doppelt.
		s.Log.Error("Geplanten Lauf einreihen", "err", err)
		return
	}
	s.Log.Info("Geplanter Lauf eingereiht", "art", d.Kind, "fenster", d.Occ.Start, "trotz_anmeldung", d.Forced, "teile", p.Parts)
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".schedule-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
