package autoupdate

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

type fakeEnsure struct {
	mu      sync.Mutex
	changed bool
	err     error
	calls   int
}

func (f *fakeEnsure) Ensure() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.changed, f.err
}

func TestReporter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "autoupdate.json") // Ordner fehlt wie beim ersten Start
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	in := &fakeEnsure{changed: true}
	open := func() *Reporter {
		return &Reporter{Inner: in, Path: path, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }}
	}
	r := open()
	check := func(what, state string, reset time.Time) {
		t.Helper()
		r.Ensure()
		if r.cur.State != state || !r.cur.ResetAt.Equal(reset) || !r.cur.CheckedAt.Equal(now) || r.cur.Validate() != nil {
			t.Fatalf("%s: %+v", what, *r.cur)
		}
	}
	check("erstes Abschalten", protocol.AutoUpdateOff, time.Time{})

	// Nach einem Neustart war sie wieder an.
	r, now = open(), now.Add(time.Hour)
	reset := now
	check("wieder eingeschaltet", protocol.AutoUpdateOff, reset)
	in.changed, now = false, now.Add(time.Hour)
	check("unverändert", protocol.AutoUpdateOff, reset)
	in.err, now = errors.New("Zugriff\nverweigert"), now.Add(time.Hour)
	check("gescheitert", protocol.AutoUpdateFailed, reset)
	if r.cur.Detail == "" {
		t.Error("Fehler ohne Text")
	}

	// Lieferung: nach einem Fehler erneut, nach Erfolg nicht mehr.
	sends := 0
	var sendErr error = errors.New("404")
	send := func(context.Context, protocol.AutoUpdateStatus) error { sends++; return sendErr }
	r.flush(context.Background(), send)
	sendErr = nil
	r.flush(context.Background(), send)
	r.flush(context.Background(), send)
	if sends != 2 {
		t.Errorf("%d Lieferungen, erwartet 2", sends)
	}
}

// Run prüft regelmäßig und liefert das Ergebnis.
func TestReporterRun(t *testing.T) {
	in := &fakeEnsure{}
	r := &Reporter{Inner: in, Path: filepath.Join(t.TempDir(), "autoupdate.json"), Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := 0
	r.Run(ctx, func(context.Context, protocol.AutoUpdateStatus) error {
		if got++; got == 2 {
			cancel()
		}
		return nil
	}, 10*time.Millisecond, time.Hour)
	// Ist beim Abbruch auch der Takt fällig, wählt select zufällig: Unter Last
	// kommen dann noch Lieferungen nach der zweiten.
	if got < 2 || in.calls < 2 {
		t.Errorf("%d Lieferungen, %d Prüfungen", got, in.calls)
	}
}
