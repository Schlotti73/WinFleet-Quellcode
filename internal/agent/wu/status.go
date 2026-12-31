package wu

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Pending macht aus einer Suche die Liste für den Server: jedes Update mit
// dem Grund, falls es außerhalb des Umfangs von E14 liegt. done sind die
// Kennungen schon installierter Updates; sie entfallen.
func Pending(updates []Update, done map[string]bool) []protocol.PendingUpdate {
	out := []protocol.PendingUpdate{}
	for _, d := range Filter(updates, nil) {
		if len(out) == protocol.MaxPendingUpdates {
			break
		}
		u := protocol.PendingUpdate{ID: d.Update.ID(), Title: protocol.CleanField(d.Update.Title), Skipped: d.Result.Reason}
		if done[u.ID] {
			continue
		}
		extras(&u, d.Update)
		for _, kb := range d.Update.KBs {
			if protocol.ValidKB(kb) && !slices.Contains(u.KBs, kb) && len(u.KBs) < 20 {
				u.KBs = append(u.KBs, kb)
			}
		}
		out = append(out, u)
	}
	return out
}

// extras ergänzt die Angaben für die Auswahl (E48). Was die Prüfung nicht
// bestünde, bleibt leer: Ein einzelner krummer Treiber darf nicht den ganzen
// Stand ungültig machen.
func extras(u *protocol.PendingUpdate, from Update) {
	if id := strings.ToLower(from.UpdateID); protocol.ValidUpdateID(id) {
		u.UpdateID = id
	}
	u.Kind, u.UserInput = from.Kind(), from.CanRequestUserInput
	u.Category = clip(protocol.CleanField(from.classification()), 100)
	if from.MaxDownloadSize > 0 && from.MaxDownloadSize < 1<<50 {
		u.Size = int64(from.MaxDownloadSize)
	}
	if u.Kind != protocol.UpdateDriver {
		return
	}
	u.Maker, u.Model = clip(protocol.CleanField(from.DriverMaker), 100), clip(protocol.CleanField(from.DriverModel), 200)
	if _, err := time.Parse(time.DateOnly, from.DriverDate); err == nil {
		u.Date = from.DriverDate
	}
}

type statusFile struct {
	Status protocol.UpdateStatus `json:"status"`
	Sent   bool                  `json:"sent"`
}

// StatusStore hält den Stand der letzten Suche (E34) in einer Datei und
// liefert ihn an den Server. Wie beim Inventar zählt nur der neueste.
type StatusStore struct {
	path string
	log  *slog.Logger

	mu   sync.Mutex
	cur  *statusFile
	wake chan struct{}
}

// OpenStatus lädt den Stand. Eine unlesbare Datei gilt als fehlend, die
// nächste Suche ersetzt sie.
func OpenStatus(path string, log *slog.Logger) (*StatusStore, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &StatusStore{path: path, log: log, wake: make(chan struct{}, 1)}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f statusFile
		if json.Unmarshal(b, &f) != nil || f.Status.Validate() != nil {
			log.Warn("Stand der Windows-Update-Suche unlesbar, wird neu erhoben", "datei", path)
		} else {
			s.cur = &f
		}
	}
	return s, nil
}

// Current ist der gespeicherte Stand; ohne Suche leer.
func (s *StatusStore) Current() protocol.UpdateStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return protocol.UpdateStatus{}
	}
	return s.cur.Status
}

// Found speichert eine erfolgreiche Suche.
func (s *StatusStore) Found(updates []protocol.PendingUpdate, now time.Time) error {
	now = now.UTC()
	return s.set(protocol.UpdateStatus{TriedAt: now, CheckedAt: now, Updates: updates})
}

// Failed speichert einen Fehlschlag und behält das Ergebnis der letzten
// erfolgreichen Suche.
func (s *StatusStore) Failed(code, detail string, now time.Time) error {
	st := s.Current()
	st.TriedAt, st.Error, st.Detail = now.UTC(), clip(code, 64), clip(protocol.CleanField(detail), 300)
	if st.CheckedAt.After(st.TriedAt) { // Uhr zurückgestellt
		st.CheckedAt = st.TriedAt
	}
	return s.set(st)
}

func (s *StatusStore) set(st protocol.UpdateStatus) error {
	if err := st.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := &statusFile{Status: st}
	if err := s.save(f); err != nil {
		return err
	}
	s.cur = f
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// Due meldet, ob eine Suche ansteht: Die letzte erfolgreiche ist einen Tag
// her und der letzte Versuch mindestens retry. Zeiten aus der Zukunft (Uhr
// zurückgestellt) zählen nicht.
func (s *StatusStore) Due(now time.Time, retry time.Duration) bool {
	st := s.Current()
	recent := func(t time.Time, d time.Duration) bool {
		return !t.IsZero() && !t.After(now.Add(time.Hour)) && now.Sub(t) < d
	}
	return !recent(st.CheckedAt, protocol.UpdateSearchEvery) && !recent(st.TriedAt, retry)
}

func (s *StatusStore) save(f *statusFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Flush liefert den Stand, falls der Server ihn noch nicht hat. Lehnt er ihn
// endgültig ab (permanent), wird er nicht erneut gesendet.
func (s *StatusStore) Flush(ctx context.Context, send func(context.Context, protocol.UpdateStatus) error, permanent func(error) bool) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil || cur.Sent {
		return
	}
	if err := send(ctx, cur.Status); err != nil {
		if permanent == nil || !permanent(err) {
			// Auch ein Server ohne diesen Pfad (404) landet hier, darum leise.
			s.log.Debug("Stand der Windows-Update-Suche noch nicht geliefert", "err", err)
			return
		}
		s.log.Warn("Server lehnt den Stand der Windows-Update-Suche ab, verworfen", "err", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != cur {
		return // inzwischen neuer Stand
	}
	done := &statusFile{Status: cur.Status, Sent: true}
	if err := s.save(done); err != nil {
		s.log.Error("Stand der Windows-Update-Suche speichern", "err", err)
		return
	}
	s.cur = done
}

// Run liefert neue Stände sofort und versucht es sonst alle interval erneut.
func (s *StatusStore) Run(ctx context.Context, send func(context.Context, protocol.UpdateStatus) error, permanent func(error) bool, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.Flush(ctx, send, permanent)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}
