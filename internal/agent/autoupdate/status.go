package autoupdate

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Ensurer stellt die Richtlinie her (Manager).
type Ensurer interface {
	Ensure() (changed bool, err error)
}

// Reporter prüft über Inner, merkt sich das Ergebnis in Path und liefert es
// an den Server (E36). Wie beim Inventar zählt nur der neueste Stand.
type Reporter struct {
	Inner Ensurer
	Path  string
	Log   *slog.Logger
	Now   func() time.Time // nil: time.Now

	check sync.Mutex // eine Prüfung gleichzeitig

	mu     sync.Mutex
	loaded bool
	cur    *protocol.AutoUpdateStatus
	sent   bool // nur im Speicher: Nach dem Start prüft der Agent ohnehin neu
	wake   chan struct{}
}

func (r *Reporter) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// load liest den letzten Stand. Eine unlesbare Datei gilt als fehlend.
// Aufrufer halten r.mu.
func (r *Reporter) load() {
	if r.loaded {
		return
	}
	r.loaded, r.wake = true, make(chan struct{}, 1)
	b, err := os.ReadFile(r.Path)
	var st protocol.AutoUpdateStatus
	if err == nil && json.Unmarshal(b, &st) == nil && st.Validate() == nil {
		r.cur = &st
	}
}

// Ensure prüft und merkt sich den Zustand. War die Automatik an, zählt das
// nur mit einem früheren Stand als „wieder eingeschaltet“: Beim ersten Mal
// schaltet der Agent sie erst ab.
func (r *Reporter) Ensure() (changed bool, err error) {
	r.check.Lock()
	defer r.check.Unlock()
	changed, err = r.Inner.Ensure()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.load()
	st := protocol.AutoUpdateStatus{CheckedAt: r.now(), State: protocol.AutoUpdateOff}
	if r.cur != nil && !r.cur.ResetAt.After(st.CheckedAt) {
		st.ResetAt = r.cur.ResetAt
	}
	switch {
	case err != nil:
		st.State, st.Detail = protocol.AutoUpdateFailed, clip(protocol.CleanField(err.Error()), 300)
	case changed && r.cur != nil:
		st.ResetAt = st.CheckedAt
	}
	r.cur, r.sent = &st, false
	if serr := r.save(st); serr != nil {
		r.Log.Warn("Zustand der automatischen Installation nicht gespeichert", "err", serr)
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return changed, err
}

func (r *Reporter) save(st protocol.AutoUpdateStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// Beim allerersten Start gibt es den Ordner noch nicht.
	if err := os.MkdirAll(filepath.Dir(r.Path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.Path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.Path)
}

func (r *Reporter) flush(ctx context.Context, send func(context.Context, protocol.AutoUpdateStatus) error) {
	r.mu.Lock()
	r.load()
	cur, sent := r.cur, r.sent
	r.mu.Unlock()
	if cur == nil || sent {
		return
	}
	if err := send(ctx, *cur); err != nil {
		// Auch ein Server ohne diesen Pfad (404) landet hier, darum leise.
		r.Log.Debug("Zustand der automatischen Installation noch nicht geliefert", "err", err)
		return
	}
	r.mu.Lock()
	r.sent = r.sent || r.cur == cur
	r.mu.Unlock()
}

// Run liefert neue Stände sofort, sonst alle retry erneut, und prüft alle
// every, bis ctx endet.
func (r *Reporter) Run(ctx context.Context, send func(context.Context, protocol.AutoUpdateStatus) error, every, retry time.Duration) {
	r.mu.Lock()
	r.load()
	r.mu.Unlock()
	check, again := time.NewTicker(every), time.NewTicker(retry)
	defer check.Stop()
	defer again.Stop()
	for {
		r.flush(ctx, send)
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			if changed, err := r.Ensure(); err != nil {
				r.Log.Warn("Automatische Installation von Windows nicht abgeschaltet", "err", err)
			} else if changed {
				r.Log.Warn("Automatische Installation von Windows war an, jetzt abgeschaltet")
			}
		case <-r.wake:
		case <-again.C:
		}
	}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
