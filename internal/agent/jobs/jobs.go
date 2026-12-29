// Package jobs ist die Auftragswarteschlange des Agents: genau ein Auftrag
// gleichzeitig, jede Befehls-ID nur einmal, Zustand dauerhaft gespeichert.
//
// Der Zustand wird vor jedem riskanten Schritt atomar geschrieben. Findet der
// Agent beim Start einen Auftrag im Zustand „läuft“, ist er mitten in der
// Ausführung beendet worden. Der Auftrag wird dann nicht wiederholt, sondern
// als unterbrochen gemeldet: lieber eine Meldung als eine zweite
// Installation auf Verdacht.
package jobs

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

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Outcome ist das Ergebnis einer Ausführung.
type Outcome struct {
	Status protocol.AckStatus // AckDone oder AckFailed
	Error  string
	Detail string
	Data   json.RawMessage
	// Detached: Der Auftrag liefert sein Ergebnis später selbst über den
	// Spool (Agent-Update, das den Agent austauscht). Die Warteschlange
	// nimmt ihn ohne Ergebnis heraus.
	Detached bool
}

// Executor führt einen gültigen Befehl aus. params ist der dekodierte
// Parameter-Typ aus protocol.
type Executor interface {
	Execute(ctx context.Context, c protocol.Command, params any) Outcome
}

// Sink nimmt Ergebnisse entgegen (der Spool).
type Sink interface {
	Put(protocol.Result) error
}

const (
	stateQueued  = "queued"
	stateRunning = "running"
	// stateSuspended: Der Auftrag hat einen Neustart ausgelöst und wird
	// danach fortgesetzt, statt als unterbrochen gemeldet zu werden.
	stateSuspended = "suspended"
)

// Meta beschreibt, woher ein Auftrag kommt. Aufträge des Servers haben
// keine; geplante Läufe tragen den Auslöser und die Angaben des Zeitplans.
type Meta struct {
	Trigger  string                 `json:"trigger,omitempty"`
	Schedule *protocol.ScheduleInfo `json:"schedule,omitempty"`
}

type job struct {
	Command    protocol.Command `json:"command"`
	State      string           `json:"state"`
	ReceivedAt time.Time        `json:"received_at"`
	StartedAt  time.Time        `json:"started_at,omitempty"`
	Meta       *Meta            `json:"meta,omitempty"`
	// Resume trägt den Stand eines Auftrags über einen Neustart; Resumes
	// zählt die Fortsetzungen (höchstens eine).
	Resume  json.RawMessage `json:"resume,omitempty"`
	Resumes int             `json:"resumes,omitempty"`
}

func (j job) trigger() string {
	if j.Meta == nil {
		return ""
	}
	return j.Meta.Trigger
}

type known struct {
	Ack   protocol.Ack `json:"ack"`
	Until time.Time    `json:"until"`
}

type state struct {
	Jobs  []job            `json:"jobs"`
	Known map[string]known `json:"known"`
}

// Queue ist die Warteschlange. Sie erfüllt client.Inbox.
type Queue struct {
	path string
	exec Executor
	sink Sink
	log  *slog.Logger
	now  func() time.Time

	// Idle läuft, wenn die Warteschlange leer ist, und zählt dabei als
	// Auftrag: Busy ist wahr, und kein anderer Auftrag startet daneben. Der
	// Agent nutzt es für das tägliche Inventar (E17). Vor Run setzen.
	Idle func(ctx context.Context)
	// Hold hält die Warteschlange an, solange es wahr liefert: Während eines
	// Agent-Updates startet kein Auftrag. Vor Run setzen.
	Hold func() bool
	// Direct führt einen Befehl sofort beim Eingang aus, an der
	// Warteschlange und an Hold vorbei; false: normal einreihen. Nur für
	// Befehle, die gleich zurückkehren und doppelt nichts anrichten
	// (backup.cancel, E38). Vor dem ersten Record setzen.
	Direct func(c protocol.Command, params any) (Outcome, bool)

	mu      sync.Mutex
	st      state
	wake    chan struct{}
	running bool
}

// Option ändert das Verhalten von Open.
type Option func(*options)

type options struct {
	hooks []func(protocol.Command) (Interruption, bool)
}

// Interruption ersetzt das Standardergebnis eines unterbrochenen Auftrags.
// Leere Felder behalten den Standard. Skip: kein Ergebnis, weil der Auftrag
// sein Ergebnis selbst liefert (Agent-Update).
type Interruption struct {
	Code   string
	Detail string
	Data   json.RawMessage
	Skip   bool
}

// WithInterruption ergänzt das Ergebnis eines unterbrochenen Auftrags. Der
// erste Haken, der true liefert, gilt.
func WithInterruption(f func(protocol.Command) (Interruption, bool)) Option {
	return func(o *options) { o.hooks = append(o.hooks, f) }
}

// WithInterrupted ergänzt das Ergebnis eines unterbrochenen Auftrags: f
// liefert einen genaueren Text und Daten, etwa den Schritt, in dem
// Uninstall-Install stehen blieb. Leerer Text: Standardtext.
func WithInterrupted(f func(protocol.Command) (detail string, data json.RawMessage)) Option {
	return WithInterruption(func(c protocol.Command) (Interruption, bool) {
		d, raw := f(c)
		return Interruption{Detail: d, Data: raw}, d != ""
	})
}

// Open lädt den Zustand aus path. Unterbrochene Aufträge werden als Ergebnis
// gemeldet und aus der Warteschlange genommen.
func Open(path string, exec Executor, sink Sink, log *slog.Logger, now func() time.Time, opts ...Option) (*Queue, error) {
	var o options
	for _, f := range opts {
		f(&o)
	}
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	q := &Queue{path: path, exec: exec, sink: sink, log: log, now: now, wake: make(chan struct{}, 1),
		st: state{Known: map[string]known{}}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &q.st); err != nil {
			// Unklarer Zustand: nicht raten, sondern melden. Die Datei bleibt
			// zur Untersuchung liegen.
			return nil, fmt.Errorf("Zustand %s unlesbar: %w", path, err)
		}
		if q.st.Known == nil {
			q.st.Known = map[string]known{}
		}
	}
	var keep []job
	for _, j := range q.st.Jobs {
		switch {
		case j.State == stateSuspended && j.Resumes == 0:
			// Nach dem Neustart fortsetzen, und zwar zuerst.
			log.Info("Auftrag wird nach dem Neustart fortgesetzt", "id", j.Command.ID, "name", string(j.Command.Name))
			j.State, j.Resumes = stateQueued, 1
			keep = append([]job{j}, keep...)
			continue
		case j.State != stateRunning && j.State != stateSuspended:
			keep = append(keep, j)
			continue
		}
		detail := "Agent wurde während der Ausführung beendet"
		if j.State == stateSuspended {
			detail = "Auftrag nach einer Fortsetzung erneut unterbrochen"
		}
		var data json.RawMessage
		code := protocol.ErrCodeInterrupted
		var in Interruption
		for _, h := range o.hooks {
			if got, ok := h(j.Command); ok {
				in = got
				break
			}
		}
		if in.Skip {
			log.Info("Unterbrochener Auftrag liefert sein Ergebnis selbst", "id", j.Command.ID, "name", string(j.Command.Name))
			continue
		}
		if in.Detail != "" {
			detail, data = in.Detail, in.Data
		}
		if in.Code != "" {
			code = in.Code
		}
		log.Warn("Auftrag beim letzten Lauf unterbrochen", "id", j.Command.ID, "name", string(j.Command.Name))
		if err := sink.Put(protocol.Result{CommandID: j.Command.ID, Status: protocol.AckFailed,
			Error: code, Detail: detail, Data: data,
			StartedAt: j.StartedAt, FinishedAt: now().UTC(), Trigger: j.trigger()}); err != nil {
			return nil, err
		}
	}
	q.st.Jobs = keep
	if err := q.save(); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *Queue) save() error {
	b, err := json.Marshal(q.st)
	if err != nil {
		return err
	}
	return writeAtomic(q.path, b)
}

// Known liefert die frühere Antwort auf eine Befehls-ID.
func (q *Queue) Known(id string) (protocol.Ack, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	k, ok := q.st.Known[id]
	return k.Ack, ok
}

// Record speichert die Antwort und reiht angenommene Befehle ein. Erst danach
// bekommt der Server die Antwort. Befehle für Direct sind danach schon
// erledigt.
func (q *Queue) Record(c protocol.Command, params any, a protocol.Ack, until time.Time) error {
	direct := false
	if a.Status == protocol.AckAccepted && q.Direct != nil {
		if _, ok := q.Known(c.ID); ok {
			return nil
		}
		var err error
		if direct, err = q.direct(c, params); err != nil {
			return err
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	for id, k := range q.st.Known {
		if k.Until.Before(now) {
			delete(q.st.Known, id)
		}
	}
	if _, ok := q.st.Known[c.ID]; ok {
		return nil
	}
	q.st.Known[c.ID] = known{Ack: a, Until: until}
	queued := a.Status == protocol.AckAccepted && !direct
	if queued {
		q.st.Jobs = append(q.st.Jobs, job{Command: c, State: stateQueued, ReceivedAt: now.UTC()})
	}
	if err := q.save(); err != nil {
		delete(q.st.Known, c.ID)
		if queued {
			q.st.Jobs = q.st.Jobs[:len(q.st.Jobs)-1]
		}
		return err
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

// direct führt c über Direct aus und legt das Ergebnis ab, bevor die Antwort
// gespeichert ist: Bricht der Agent dazwischen ab, stellt der Server den
// Befehl erneut zu, und er läuft ein zweites Mal ohne Wirkung.
func (q *Queue) direct(c protocol.Command, params any) (bool, error) {
	started := q.now()
	out, ok := q.Direct(c, params)
	if !ok {
		return false, nil
	}
	finished := q.now()
	q.log.Info("Auftrag sofort ausgeführt", "id", c.ID, "name", string(c.Name), "status", string(out.Status), "error", out.Error, "detail", out.Detail)
	return true, q.sink.Put(protocol.Result{CommandID: c.ID, Status: out.Status, Error: out.Error, Detail: clip(out.Detail, 2000),
		StartedAt: started.UTC(), FinishedAt: finished.UTC(), Data: out.Data})
}

// EnqueueLocal reiht einen Auftrag ein, den der Agent selbst erzeugt hat
// (geplanter Lauf). Er braucht keine Antwort an den Server.
func (q *Queue) EnqueueLocal(c protocol.Command, m Meta) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.st.Jobs = append(q.st.Jobs, job{Command: c, State: stateQueued, ReceivedAt: q.now().UTC(), Meta: &m})
	if err := q.save(); err != nil {
		q.st.Jobs = q.st.Jobs[:len(q.st.Jobs)-1]
		return err
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

// Has meldet, ob ein Auftrag mit diesem Namen wartet oder läuft.
func (q *Queue) Has(name protocol.Name) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, j := range q.st.Jobs {
		if j.Command.Name == name {
			return true
		}
	}
	return false
}

type ctxKey struct{}

type runCtx struct {
	q      *Queue
	id     string
	meta   *Meta
	resume json.RawMessage
}

// MetaFrom liefert die Herkunft des laufenden Auftrags oder nil.
func MetaFrom(ctx context.Context) *Meta {
	if rc, ok := ctx.Value(ctxKey{}).(*runCtx); ok {
		return rc.meta
	}
	return nil
}

// ResumeFrom liefert den gespeicherten Stand, wenn der Auftrag nach einem
// Neustart fortgesetzt wird, sonst nil.
func ResumeFrom(ctx context.Context) json.RawMessage {
	if rc, ok := ctx.Value(ctxKey{}).(*runCtx); ok {
		return rc.resume
	}
	return nil
}

// Suspend speichert den Stand des laufenden Auftrags, bevor er einen
// Neustart auslöst. Endet der Agent danach, wird der Auftrag beim nächsten
// Start einmal mit diesem Stand fortgesetzt (ResumeFrom). Kehrt der Auftrag
// normal zurück (Neustart abgebrochen), endet er wie jeder andere.
func Suspend(ctx context.Context, data json.RawMessage) error {
	rc, ok := ctx.Value(ctxKey{}).(*runCtx)
	if !ok {
		return errors.New("kein laufender Auftrag")
	}
	q := rc.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.st.Jobs) == 0 || q.st.Jobs[0].Command.ID != rc.id {
		return errors.New("Auftrag nicht mehr in der Warteschlange")
	}
	if q.st.Jobs[0].Resumes > 0 {
		return errors.New("Auftrag wurde schon einmal fortgesetzt")
	}
	j := &q.st.Jobs[0]
	prevState, prevResume := j.State, j.Resume
	j.State, j.Resume = stateSuspended, data
	if err := q.save(); err != nil {
		j.State, j.Resume = prevState, prevResume
		return err
	}
	return nil
}

// Busy meldet, ob gerade ein Auftrag läuft oder die Warteschlange für ein
// Update angehalten ist.
func (q *Queue) Busy() bool {
	q.mu.Lock()
	running := q.running
	q.mu.Unlock()
	return running || q.held()
}

func (q *Queue) held() bool { return q.Hold != nil && q.Hold() }

// Wake lässt die Warteschlange sofort erneut nachsehen, etwa wenn Hold
// wieder falsch liefert.
func (q *Queue) Wake() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Pending liefert die Zahl wartender Aufträge.
func (q *Queue) Pending() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.st.Jobs)
}

// Run arbeitet die Warteschlange ab, ein Auftrag nach dem anderen, bis ctx
// endet. Ein laufender Auftrag bekommt das Ende über ctx mit.
func (q *Queue) Run(ctx context.Context) {
	for ctx.Err() == nil {
		for q.step(ctx) {
			if ctx.Err() != nil {
				return
			}
		}
		q.idle(ctx)
		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		case <-time.After(time.Minute):
		}
	}
}

func (q *Queue) idle(ctx context.Context) {
	if q.Idle == nil || ctx.Err() != nil || q.held() {
		return
	}
	q.mu.Lock()
	if len(q.st.Jobs) > 0 || q.running {
		q.mu.Unlock()
		return
	}
	q.running = true
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		q.running = false
		q.mu.Unlock()
	}()
	q.Idle(ctx)
}

// step führt den nächsten Auftrag aus. false heißt: nichts zu tun.
func (q *Queue) step(ctx context.Context) bool {
	if q.held() {
		return false
	}
	q.mu.Lock()
	if len(q.st.Jobs) == 0 {
		q.mu.Unlock()
		return false
	}
	if ctx.Err() != nil {
		q.mu.Unlock()
		return false
	}
	j := &q.st.Jobs[0]
	c := j.Command
	if j.State == stateRunning {
		// Nur möglich, wenn eine Ausführung in diesem Prozess abgebrochen
		// wurde. Nie ein zweites Mal starten; der nächste Start meldet sie
		// als unterbrochen.
		q.mu.Unlock()
		return false
	}
	now := q.now()
	check := now
	if j.Resume != nil {
		// Fortsetzung nach einem Neustart: Der Auftrag war schon angenommen,
		// seine Ablaufzeit gilt dafür nicht mehr.
		check = c.IssuedAt
	}
	params, verr := c.Validate(check)
	if verr != nil {
		// Abgelaufen oder (nach einem Agent-Update mit strengerer Prüfung)
		// nicht mehr gültig: nicht ausführen.
		status, code := protocol.AckFailed, protocol.ErrorCode(verr)
		if errors.Is(verr, protocol.ErrExpired) {
			status = protocol.AckExpired
		}
		q.st.Jobs = q.st.Jobs[1:]
		err := q.finish(protocol.Result{CommandID: c.ID, Status: status, Error: code, Detail: verr.Error(),
			StartedAt: now.UTC(), FinishedAt: now.UTC(), Trigger: j.trigger()})
		q.mu.Unlock()
		if err != nil {
			q.log.Error("Ergebnis ablegen", "id", c.ID, "err", err)
		}
		return true
	}
	j.State = stateRunning
	if j.StartedAt.IsZero() {
		j.StartedAt = now.UTC()
	}
	started := j.StartedAt
	rc := &runCtx{q: q, id: c.ID, meta: j.Meta, resume: j.Resume}
	trigger := j.trigger()
	if err := q.save(); err != nil {
		j.State = stateQueued
		q.mu.Unlock()
		q.log.Error("Zustand speichern, Auftrag nicht gestartet", "id", c.ID, "err", err)
		return false
	}
	q.running = true
	q.mu.Unlock()

	q.log.Info("Auftrag startet", "id", c.ID, "name", string(c.Name), "fortsetzung", rc.resume != nil, "auslöser", trigger)
	out := q.exec.Execute(context.WithValue(ctx, ctxKey{}, rc), c, params)
	if ctx.Err() != nil {
		// Der Dienst wird beendet. Der Auftrag bleibt „läuft“ und wird beim
		// nächsten Start als unterbrochen gemeldet.
		q.mu.Lock()
		q.running = false
		q.mu.Unlock()
		return false
	}
	if out.Detached {
		q.log.Info("Auftrag liefert sein Ergebnis später selbst", "id", c.ID, "name", string(c.Name))
		q.mu.Lock()
		defer q.mu.Unlock()
		q.running = false
		q.st.Jobs = q.st.Jobs[1:]
		if err := q.save(); err != nil {
			q.log.Error("Zustand speichern", "id", c.ID, "err", err)
		}
		return true
	}
	finished := q.now()
	if out.Status != protocol.AckDone && out.Status != protocol.AckFailed {
		out.Status, out.Error = protocol.AckFailed, "internal"
	}
	r := protocol.Result{CommandID: c.ID, Status: out.Status, Error: out.Error, Detail: clip(out.Detail, 2000),
		StartedAt: started, FinishedAt: finished.UTC(), Data: out.Data, Trigger: trigger}
	q.log.Info("Auftrag beendet", "id", c.ID, "name", string(c.Name), "status", string(r.Status), "error", r.Error,
		"dauer", finished.Sub(started).Round(time.Millisecond))

	q.mu.Lock()
	defer q.mu.Unlock()
	q.running = false
	q.st.Jobs = q.st.Jobs[1:]
	if err := q.finish(r); err != nil {
		q.log.Error("Ergebnis ablegen", "id", c.ID, "err", err)
	}
	return true
}

// finish legt das Ergebnis ab und speichert dann den Zustand. In dieser
// Reihenfolge geht bei einem Absturz dazwischen nichts verloren: Der Auftrag
// steht noch als „läuft“ da, beim Start entsteht ein Ergebnis
// „unterbrochen“, und der Spool behält das erste Ergebnis.
func (q *Queue) finish(r protocol.Result) error {
	if err := q.sink.Put(r); err != nil {
		return err
	}
	return q.save()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	for len(string(r)) > n {
		r = r[:len(r)-1]
	}
	return string(r)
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
