// Package defender prüft Microsoft Defender und aktualisiert die
// Definitionen (E20).
//
// Periodic liest den Stand jede Stunde, auch ohne Wartungsfenster. Sind die
// Definitionen älter als 24 Stunden und ist Defender der aktive Virenschutz,
// stößt es sofort ein Update an, höchstens einmal am Tag, damit ein PC ohne
// Internet nicht ständig lädt. Mit einem Abstand aus der Policy
// (defender_hours) aktualisiert es stattdessen alle so viele Stunden, ohne
// auf das Alter der Definitionen zu schauen. Update (Befehl defender.update)
// wirkt immer.
// Der letzte Stand liegt in state\defender.json und geht mit jedem
// Heartbeat an den Server.
package defender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Scripter führt ein eingebettetes Skript aus (runner.Runner).
type Scripter interface {
	Run(ctx context.Context, script string, params any, timeout time.Duration) (runner.Result, error)
}

// Engine hält den letzten Stand und führt Prüfung und Update aus.
type Engine struct {
	Scripts Scripter
	Log     *slog.Logger
	Now     func() time.Time
	// Path ist die Datei mit dem letzten Stand.
	Path string
	// CheckEvery: Abstand der Prüfung. RetryEvery: Abstand nach
	// einer gescheiterten Prüfung.
	CheckEvery    time.Duration
	RetryEvery    time.Duration
	StatusTimeout time.Duration
	UpdateTimeout time.Duration
	// Interval ist der Abstand der automatischen Updates aus der Policy;
	// nil oder 0 heißt Standard (E20).
	Interval func() time.Duration

	mu      sync.Mutex
	cur     *protocol.DefenderStatus
	lastTry time.Time
	// unclear: seit wann Defender nicht antwortet, während cur noch den
	// letzten bekannten Stand nennt. Dann prüft Periodic nach RetryEvery.
	unclear time.Time
	// logged ist der zuletzt ins Log geschriebene Stand. „Defender geprüft“
	// kommt nur bei einer Änderung dorthin, nicht jede Stunde (changed).
	logged string
}

// ErrUnreadable heißt, dass Defender gerade nicht antwortet, etwa weil sein
// Dienst nach einem Update neu startet. Der letzte bekannte Stand bleibt.
var ErrUnreadable = errors.New("Defender antwortet gerade nicht")

// New lädt den gespeicherten Stand; eine unlesbare Datei gilt als leer.
func New(s Scripter, path string, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{Scripts: s, Log: log, Now: time.Now, Path: path, CheckEvery: time.Hour, RetryEvery: time.Hour,
		StatusTimeout: 2 * time.Minute, UpdateTimeout: 15 * time.Minute}
	if b, err := os.ReadFile(path); err == nil {
		var st protocol.DefenderStatus
		if err := json.Unmarshal(b, &st); err == nil && st.Validate() == nil {
			e.cur = &st
			if !st.Present {
				// Bis 0.10.2 hieß jede gescheiterte Abfrage „nicht vorhanden“.
				e.unclear = st.CheckedAt
			}
		} else {
			log.Warn("Gespeicherter Defender-Stand unbrauchbar", "err", err)
		}
	}
	return e
}

// Current ist der letzte Stand für den Heartbeat; nil, solange keiner bekannt ist.
func (e *Engine) Current() *protocol.DefenderStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cur == nil {
		return nil
	}
	c := *e.cur
	return &c
}

// UpdateError ist ein gescheitertes Update; HResult kommt unverändert von Defender.
type UpdateError struct {
	HResult int64
	Message string
}

func (e *UpdateError) Error() string {
	return fmt.Sprintf("Update der Definitionen gescheitert, HRESULT 0x%08X: %s", uint32(e.HResult), e.Message)
}

// RunError ist ein gescheiterter Skriptlauf, mit stderr zur Diagnose.
type RunError struct {
	Err    error
	Stderr string
}

func (e *RunError) Error() string { return e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

type scriptOut struct {
	Status struct {
		Present          bool   `json:"present"`
		Unreadable       bool   `json:"unreadable"`
		Mode             string `json:"mode"`
		AntivirusEnabled bool   `json:"antivirus_enabled"`
		RealTime         bool   `json:"realtime"`
		SignatureVersion string `json:"signature_version"`
		SignatureUpdated string `json:"signature_updated"`
		ProductVersion   string `json:"product_version"`
	} `json:"status"`
	Update *struct {
		HResult int64  `json:"hresult"`
		Message string `json:"message"`
	} `json:"update"`
	Exclusion *struct {
		Present bool `json:"present"`
	} `json:"exclusion"`
}

// run liefert den Stand. Antwortet Defender nicht, ist er leer und der Fehler
// ErrUnreadable, bei einem gescheiterten Update zusammen mit UpdateError.
func (e *Engine) run(ctx context.Context, action string) (protocol.DefenderStatus, error) {
	timeout := e.StatusTimeout
	if action == "update" {
		timeout = e.UpdateTimeout
	}
	r, err := e.Scripts.Run(ctx, ps.Defender, map[string]string{"action": action}, timeout)
	if err != nil {
		return protocol.DefenderStatus{}, &RunError{Err: err, Stderr: r.Stderr}
	}
	var out scriptOut
	if err := json.Unmarshal(r.Data, &out); err != nil {
		return protocol.DefenderStatus{}, fmt.Errorf("Ausgabe von defender.ps1 unlesbar: %w", err)
	}
	s := out.Status
	st := protocol.DefenderStatus{CheckedAt: e.Now().UTC(), Present: s.Present, Mode: field(s.Mode), AntivirusEnabled: s.AntivirusEnabled,
		RealTime: s.RealTime, SignatureVersion: field(s.SignatureVersion), ProductVersion: field(s.ProductVersion)}
	if s.SignatureUpdated != "" {
		if t, err := time.Parse(time.RFC3339Nano, s.SignatureUpdated); err == nil {
			st.SignatureUpdated = t.UTC()
		} else {
			e.Log.Warn("Zeitpunkt der Definitionen unlesbar", "wert", field(s.SignatureUpdated))
		}
	}
	if s.Unreadable {
		err = ErrUnreadable
	}
	if out.Update != nil && out.Update.HResult != 0 {
		err = errors.Join(&UpdateError{HResult: out.Update.HResult, Message: clip(protocol.CleanField(out.Update.Message), 300)}, err)
	}
	return st, err
}

// field bereinigt einen Wert vom PC für die Grenzen aus DefenderStatus.Validate.
func field(s string) string { return clip(protocol.CleanField(s), 64) }

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// keep meldet, ob der bisherige Stand trotz ausbleibender Antwort noch gilt.
// Schweigt Defender bei einer späteren Prüfung immer noch, gilt er als nicht
// abfragbar: Ein abgeschalteter Defender soll auffallen.
func (e *Engine) keep(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cur != nil && !e.cur.Present {
		return false
	}
	if e.unclear.IsZero() || now.Before(e.unclear) {
		e.unclear = now
	}
	return now.Sub(e.unclear) < e.RetryEvery/2
}

// Check liest den Stand und behält die Angaben zum letzten Update-Versuch.
// Bei ErrUnreadable bleibt der bisherige Stand gespeichert.
func (e *Engine) Check(ctx context.Context) (protocol.DefenderStatus, error) {
	st, err := e.run(ctx, "status")
	if err != nil && (!errors.Is(err, ErrUnreadable) || e.keep(e.Now())) {
		return st, err
	}
	e.mu.Lock()
	e.unclear = time.Time{}
	if e.cur != nil {
		st.UpdateTriedAt, st.UpdateError = e.cur.UpdateTriedAt, e.cur.UpdateError
	}
	e.mu.Unlock()
	e.store(st)
	return st, nil
}

// Update liest den Stand, aktualisiert die Definitionen und liest erneut.
// Auch ein gescheitertes Update liefert den Stand danach.
func (e *Engine) Update(ctx context.Context) (before, after protocol.DefenderStatus, err error) {
	before, err = e.Check(ctx)
	if err != nil {
		return before, before, err
	}
	after, err = e.run(ctx, "update")
	var ue *UpdateError
	silent := errors.Is(err, ErrUnreadable)
	if err != nil && !errors.As(err, &ue) && !silent {
		return before, before, err
	}
	if silent {
		// Eben hat Defender noch geantwortet: Der Stand von vorher gilt weiter,
		// Periodic sieht bald wieder nach.
		after = before
		if before.Present {
			e.mu.Lock()
			e.unclear = e.Now()
			e.mu.Unlock()
		}
	}
	after.UpdateError = ""
	after.UpdateTriedAt = e.Now().UTC()
	if ue != nil {
		after.UpdateError = clip(ue.Error(), 500)
	}
	e.store(after)
	return before, after, err
}

// intervalSlack gleicht aus, dass Prüfung und Update-Zeitpunkt eines Laufs
// Sekunden auseinanderliegen; sonst fiele jedes zweite Update aus.
const intervalSlack = 5 * time.Minute

func (e *Engine) interval() time.Duration {
	if e.Interval == nil {
		return 0
	}
	if iv := e.Interval(); iv > 0 {
		return max(iv, time.Hour)
	}
	return 0
}

// Periodic prüft, wenn die letzte Prüfung CheckEvery zurückliegt, und
// aktualisiert veraltete Definitionen. Mit Abstand aus der Policy
// aktualisiert es, sobald das letzte Update so lange her ist. Für den
// Leerlauf der Warteschlange. Hat Defender zuletzt nicht geantwortet, prüft
// es nach RetryEvery wieder.
func (e *Engine) Periodic(ctx context.Context) {
	now := e.Now()
	iv := e.interval()
	checkEvery := e.CheckEvery
	if iv > 0 && iv <= checkEvery {
		checkEvery = iv - intervalSlack
	}
	e.mu.Lock()
	due := e.cur == nil || !e.unclear.IsZero() || now.Sub(e.cur.CheckedAt) >= checkEvery
	if !due || (!e.lastTry.IsZero() && now.Sub(e.lastTry) < e.RetryEvery) {
		e.mu.Unlock()
		return
	}
	e.lastTry = now
	e.mu.Unlock()

	st, err := e.Check(ctx)
	if err != nil {
		if ctx.Err() == nil {
			e.Log.Warn("Defender nicht prüfbar, neuer Versuch später", "err", err, "in", e.RetryEvery)
		}
		return
	}
	age := "unbekannt"
	if !st.SignatureUpdated.IsZero() {
		age = st.SignatureAge(now).Round(time.Minute).String()
	}
	level := slog.LevelDebug
	if e.changed(st) {
		level = slog.LevelInfo
	}
	e.Log.Log(ctx, level, "Defender geprüft", "aktiv", st.Active(), "echtzeitschutz", st.RealTime, "definitionen", st.SignatureVersion,
		"alter", age)
	if !st.Active() {
		return
	}
	if iv > 0 {
		if !st.UpdateTriedAt.IsZero() && now.Sub(st.UpdateTriedAt) < iv-intervalSlack {
			return
		}
	} else if !st.SignatureOlder(now, protocol.DefenderUpdateAfter) ||
		(!st.UpdateTriedAt.IsZero() && now.Sub(st.UpdateTriedAt) < protocol.DefenderUpdateAfter) {
		return
	}
	_, after, err := e.Update(ctx)
	if err != nil {
		e.Log.Warn("Defender-Definitionen nicht aktualisiert", "err", err)
		return
	}
	e.changed(after)
	e.Log.Info("Defender-Definitionen aktualisiert", "vorher", st.SignatureVersion, "jetzt", after.SignatureVersion)
}

// changed meldet, ob sich seit der letzten Zeile im Log etwas geändert hat,
// und merkt sich den neuen Stand.
func (e *Engine) changed(st protocol.DefenderStatus) bool {
	key := fmt.Sprint(st.Active(), st.RealTime, st.SignatureVersion)
	e.mu.Lock()
	defer e.mu.Unlock()
	if key == e.logged {
		return false
	}
	e.logged = key
	return true
}

func (e *Engine) store(st protocol.DefenderStatus) {
	e.mu.Lock()
	e.cur = &st
	e.mu.Unlock()
	b, err := json.Marshal(st)
	if err == nil {
		err = writeAtomic(e.Path, b)
	}
	if err != nil {
		e.Log.Warn("Defender-Stand nicht gespeichert", "err", err)
	}
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
