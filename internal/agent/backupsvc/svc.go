// Package backupsvc ist die Sicherung im Dienst des Agents (B2): wann ein
// Lauf beginnt (Sicherungsfenster, Nachholen, backup.run, Fortsetzen nach
// einem Agent-Update), unter welchen Bedingungen er läuft (I14) und wie er
// endet. Den Lauf selbst führt backupjob über VSS-Snapshots aus.
//
// Ohne Sicherungs-Policy tut der Dienst nichts und meldet sich nie beim
// Server (E21, I1).
package backupsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/hypervhost"
	"github.com/Schlotti73/WinFleet/internal/agent/schedule"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Client ist der Upload-Weg (client.Client).
type Client interface {
	backupjob.Server
	BackupBegin(ctx context.Context, req protocol.BackupBeginRequest) (protocol.BackupBeginResponse, error)
	BackupEnd(ctx context.Context, run string, req protocol.BackupEndRequest) error
	BackupProgress(ctx context.Context, run string, p protocol.BackupProgress) error
}

// Gründe, mit denen ein Lauf ohne Stand endet.
const (
	ReasonWindowEnd   = "window_end"
	ReasonBattery     = "battery"
	ReasonMetered     = "metered"
	ReasonAgentUpdate = "agent_update"
	ReasonShutdown    = "shutdown"
	ReasonVSS         = "vss"
	ReasonVSSBusy     = "vss_busy"
	ReasonNoSpace     = "no_space"
	ReasonError       = "error"
	ReasonCancelled   = "cancelled" // im Webinterface abgebrochen (E38)
)

// Vorgaben.
const (
	DefaultEvery       = 30 * time.Second
	DefaultRetry       = 5 * time.Minute  // nach busy, VSS belegt oder Netzfehler
	DefaultErrorRetry  = 15 * time.Minute // nach einem Fehler im Lauf
	DefaultUpdateGrace = 30 * time.Minute // I7: so lange wartet ein Agent-Update
	DefaultForceAfter  = 2 * time.Minute  // danach endet ein angehaltener Lauf erzwungen
	conditionEvery     = 30 * time.Second // Akku und Netz während des Laufs
)

// Service ist die Sicherung im Dienst.
type Service struct {
	Client Client
	PC     backup.ID
	// Policy liefert die Sicherungs-Policy; ok ist false ohne sie.
	Policy func() (protocol.BackupPolicy, bool)
	State  string // Zustandsordner der Sicherung, nur für SYSTEM
	// AgentDir ist der Datenordner des Agents, fest ausgenommen.
	AgentDir     string
	FS           backupjob.FS
	ListVolumes  func() ([]vss.Volume, error)
	Snapshot     func(ctx context.Context, vols []vss.Volume, opt vss.Options) (*vss.Set, error)
	ReadMS       func() ([]backupjob.MSItem, error)
	ReadProfiles func() ([]backupjob.Profile, error)
	SystemDrive  byte
	OnBattery    func() (bool, error)
	Metered      func() (bool, error)
	Awake        func() (func(), error)
	// HyperVHost: Der PC ist ein Hyper-V-Host. OpenHyperV liefert den Zugang
	// zu seinen VMs (S6), oder hypervhost.ErrBusy, solange ein anderes Skript
	// läuft.
	HyperVHost func() bool
	OpenHyperV func() (HyperV, error)
	// Exe ist die Datei des Agents. OpenDefender liefert den Zugang zu ihrer
	// Ausnahme bei Defender (E37), oder runner.ErrBusy, solange ein anderes
	// Skript läuft; nil: ohne.
	Exe          string
	OpenDefender func() (Defender, error)
	// Hold hält neue Läufe an, solange ein Agent-Update offen ist; ein
	// Rücksprung bräche den Lauf sonst ab.
	Hold func() bool
	// Background führt den Lauf mit niedriger CPU- und I/O-Priorität aus.
	Background func(func())
	// Log ist die eigene Spur der Sicherung (log\backup.log), Main das
	// Log des Agents für Beginn und Ende.
	Log, Main *slog.Logger
	Now       func() time.Time
	Loc       *time.Location

	Every, Retry, ErrorRetry, UpdateGrace, ForceAfter time.Duration
	// CondEvery: so oft fragt der Lauf Akku und Netz ab (Vorgabe 30 s,
	// negativ: bei jeder Prüfung).
	CondEvery time.Duration
	// ProgressEvery ist der Abstand der Fortschrittsmeldungen (Vorgabe
	// protocol.BackupProgressEvery).
	ProgressEvery time.Duration
	// ExclusionEvery: siehe DefaultExclusionEvery.
	ExclusionEvery time.Duration

	mu      sync.Mutex
	st      state
	running bool
	paused  bool
	ended   chan struct{} // geschlossen, wenn der laufende Lauf endet
	stop    atomic.Value  // string: Grund zum Anhalten von außen
	cancel  context.CancelFunc
	runID   string              // Lauf beim Server, leer vor dem Beginn
	aborted bool                // der laufende Lauf ist mit Cancel abgebrochen
	prog    *backupjob.Progress // Stand des laufenden Laufs, nur für Overview
	wake    chan struct{}
	started time.Time
	cond    condCache
	blocked string // zuletzt geloggter Grund, der einen fälligen Lauf aufhält

	// left sind Prüfpunkte der Sicherung, die noch zu löschen sind, wie in
	// checkpointsFile; nur Open und die Schleife von Run nutzen sie.
	left     []hypervhost.Checkpoint
	nextTidy time.Time

	// excluded ist die eigene Ausnahme bei Defender, wie in exclusionFile.
	// Während eines Laufs gehört sie holdExclusion, sonst der Schleife von
	// Run.
	excluded      *exclusionNote
	nextExclusion time.Time
	exclusionWait time.Duration
}

// state ist der gespeicherte Stand (state\backup\service.json).
type state struct {
	// Handled ist der Beginn des zuletzt erledigten Fensters oder der
	// Zeitpunkt, zu dem ein Lauf abgebrochen wurde.
	Handled time.Time `json:"handled"`
	// Since: Ab hier zählen verpasste Fenster.
	Since time.Time `json:"since"`
	// Requested ist ein offener backup.run mit Auftrags-ID.
	Requested   bool   `json:"requested"`
	RequestedID string `json:"requested_id,omitempty"`
	// Resume: Ein Lauf wurde für ein Agent-Update abgebrochen und beginnt
	// direkt danach neu (I7), mit Art und Ende des ursprünglichen Laufs.
	Resume         bool      `json:"resume"`
	ResumeKind     string    `json:"resume_kind,omitempty"`
	ResumeDeadline time.Time `json:"resume_deadline,omitempty"`
	ResumeWindow   time.Time `json:"resume_window,omitempty"`
	// ResumeID ist der Auftrag backup.run des abgebrochenen Laufs: Der
	// fortgesetzte Lauf meldet sich beim Server wieder als „Jetzt sichern“.
	ResumeID string `json:"resume_id,omitempty"`
	// NotBefore hält Versuche nach busy oder Fehlern auf.
	NotBefore time.Time `json:"not_before"`
	// Last ist das Ende des letzten Laufs mit Ergebnis.
	Last       time.Time `json:"last,omitempty"`
	LastStatus string    `json:"last_status,omitempty"`
	// LastDone und LastBytes: Ende und Größe der letzten fertigen Sicherung,
	// für das Symbol im Infobereich (ab 0.10.3).
	LastDone  time.Time `json:"last_done,omitzero"`
	LastBytes int64     `json:"last_bytes,omitempty"`
}

const stateFile = "service.json"

// trigger ist ein fälliger Lauf.
type trigger struct {
	kind      string    // protocol.BackupKind*
	orig      string    // bei resume: Art des abgebrochenen Laufs
	deadline  time.Time // leer: ohne Ende
	window    time.Time // Beginn des Fensters, das der Lauf erledigt
	commandID string
}

// Open lädt den Stand.
func (s *Service) Open() error {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Loc == nil {
		s.Loc = time.Local
	}
	if s.Log == nil {
		s.Log = slog.New(slog.DiscardHandler)
	}
	if s.Main == nil {
		s.Main = s.Log
	}
	if s.Every == 0 {
		s.Every = DefaultEvery
	}
	if s.Retry == 0 {
		s.Retry = DefaultRetry
	}
	if s.ErrorRetry == 0 {
		s.ErrorRetry = DefaultErrorRetry
	}
	if s.CondEvery == 0 {
		s.CondEvery = conditionEvery
	}
	if s.UpdateGrace == 0 {
		s.UpdateGrace = DefaultUpdateGrace
	}
	if s.ForceAfter == 0 {
		s.ForceAfter = DefaultForceAfter
	}
	if s.Background == nil {
		s.Background = func(f func()) { f() }
	}
	s.wake = make(chan struct{}, 1)
	s.started = s.Now()
	s.stop.Store("")
	if err := os.MkdirAll(s.State, 0o700); err != nil {
		return err
	}
	if err := s.loadCheckpoints(); err != nil {
		return err
	}
	if err := s.loadExclusion(); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(s.State, stateFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		s.Log.Error("Stand der Sicherung unlesbar, beginne neu", "err", err)
		s.st = state{}
	}
	return nil
}

func (s *Service) save() {
	b, err := json.Marshal(s.st)
	if err == nil {
		err = writeAtomic(filepath.Join(s.State, stateFile), b)
	}
	if err != nil {
		s.Log.Error("Stand der Sicherung speichern", "err", err)
	}
}

// Enabled meldet eine gültige Sicherungs-Policy.
func (s *Service) Enabled() bool {
	_, ok := s.Policy()
	return ok
}

// ErrOff: keine Sicherungs-Policy (E21).
var ErrOff = errors.New("Sicherung für diesen PC nicht eingeschaltet")

// Request merkt einen Lauf für backup.run vor. Läuft schon einer, genügt
// der.
func (s *Service) Request(commandID string) (string, error) {
	if !s.Enabled() {
		return "", ErrOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running && !s.aborted {
		return "Sicherung läuft schon", nil
	}
	if !protocol.ValidCommandID(commandID) {
		commandID = ""
	}
	s.st.Requested, s.st.RequestedID, s.st.NotBefore = true, commandID, time.Time{}
	s.save()
	s.poke()
	return "Sicherung angefordert", nil
}

// Cancel bricht den Lauf run ab (E38) und kehrt sofort zurück. Der Lauf hält
// an der nächsten Stelle an, spätestens nach ForceAfter erzwungen;
// Hochgeladenes bleibt. Sein Fenster gilt als erledigt, ein offenes „Jetzt
// sichern“ und ein Fortsetzen verfallen. Ein anderer Lauf ist nie betroffen.
func (s *Service) Cancel(run string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || run == "" || s.runID != run {
		return "Dieser Lauf läuft nicht mehr"
	}
	if s.aborted {
		return "Sicherung wird schon angehalten"
	}
	s.aborted = true
	s.stop.Store(ReasonCancelled)
	// Sofort speichern: Auch wenn der PC gleich ausgeht, beginnt der Lauf
	// nicht von selbst neu. Der Zeitpunkt erledigt das offene Fenster und
	// alle verpassten davor.
	if now := s.Now(); now.After(s.st.Handled) {
		s.st.Handled = now
	}
	s.st.Requested, s.st.RequestedID, s.st.Resume, s.st.ResumeID, s.st.NotBefore = false, "", false, "", time.Time{}
	s.save()
	s.Main.Info("Sicherung wird im Webinterface abgebrochen", "lauf", run)
	cancel, ended := s.cancel, s.ended
	go func() {
		t := time.NewTimer(s.ForceAfter)
		defer t.Stop()
		select {
		case <-ended:
		case <-t.C:
			s.Log.Warn("Abbruch erzwungen, der Lauf hält nicht von selbst an", "lauf", run)
			cancel()
		}
	}()
	return "Sicherung wird angehalten"
}

// began merkt sich die ID des laufenden Laufs für Cancel.
func (s *Service) began(run string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runID = run
}

// endReason ist der Grund eines Laufs, dessen ctx endet.
func (s *Service) endReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aborted {
		return ReasonCancelled
	}
	if r, _ := s.stop.Load().(string); r == ReasonAgentUpdate {
		return r // PauseForUpdate hat das Ende erzwungen
	}
	return ReasonShutdown
}

// endedOutcome ist der Ausgang dazu: Nach einem Agent-Update geht der Lauf weiter,
// auch wenn sein Ende erzwungen war.
func endedOutcome(reason string) outcome {
	if reason == ReasonAgentUpdate {
		return outcome{status: outcomeStopped, reason: reason}
	}
	return outcome{status: outcomeShutdown}
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Busy meldet einen laufenden Lauf.
func (s *Service) Busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// PauseForUpdate hält neue Läufe an und wartet auf einen laufenden,
// höchstens UpdateGrace; danach hält es ihn mit agent_update an (I7). Der
// nächste Lauf beginnt direkt nach dem Update. resume hebt die Pause auf,
// wenn das Update nicht zustande kommt.
func (s *Service) PauseForUpdate(ctx context.Context) (resume func()) {
	s.mu.Lock()
	s.paused = true
	ended := s.ended
	running := s.running
	s.mu.Unlock()
	resume = func() {
		s.mu.Lock()
		s.paused = false
		s.mu.Unlock()
		s.poke()
	}
	if !running {
		return resume
	}
	s.Main.Info("Agent-Update wartet auf die laufende Sicherung", "höchstens", s.UpdateGrace)
	t := time.NewTimer(s.UpdateGrace)
	defer t.Stop()
	select {
	case <-ended:
		return resume
	case <-ctx.Done():
		return resume
	case <-t.C:
	}
	// Ein Abbruch von Hand geht vor, sonst begänne der Lauf danach neu.
	s.stop.CompareAndSwap("", ReasonAgentUpdate)
	// Der Lauf lädt den gesammelten Pack noch hoch; danach erzwingen.
	force := time.NewTimer(s.ForceAfter)
	defer force.Stop()
	select {
	case <-ended:
	case <-ctx.Done():
	case <-force.C:
		s.mu.Lock()
		if s.cancel != nil {
			s.cancel()
		}
		s.mu.Unlock()
		<-ended
	}
	return resume
}

// Run prüft regelmäßig, ob ein Lauf fällig ist, bis ctx endet.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.Every)
	defer t.Stop()
	for {
		s.tidyCheckpoints(ctx)
		s.tidyExclusion(ctx)
		if tr, ok := s.due(); ok {
			s.run(ctx, tr)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// due entscheidet, ob jetzt ein Lauf beginnt.
func (s *Service) due() (trigger, bool) {
	p, ok := s.Policy()
	if !ok {
		return trigger{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.paused || (s.Hold != nil && s.Hold()) {
		return trigger{}, false
	}
	now := s.Now()
	if len(p.Windows) > 0 && s.st.Since.IsZero() {
		s.st.Since = now
		s.save()
	}
	if s.st.Resume && !s.st.ResumeDeadline.IsZero() && !now.Before(s.st.ResumeDeadline) {
		// Das Fenster des abgebrochenen Laufs ist inzwischen vorbei.
		s.st.Resume = false
		if s.st.ResumeWindow.After(s.st.Handled) {
			s.st.Handled = s.st.ResumeWindow
		}
		s.save()
	}
	if now.Before(s.st.NotBefore) {
		return trigger{}, false
	}
	var tr trigger
	switch {
	case s.st.Resume:
		tr = trigger{kind: protocol.BackupKindResume, orig: s.st.ResumeKind, commandID: s.st.ResumeID, deadline: s.st.ResumeDeadline, window: s.st.ResumeWindow}
	case s.st.Requested:
		tr = trigger{kind: protocol.BackupKindNow, commandID: s.st.RequestedID}
	default:
		if c, ok := schedule.Current(p.Windows, now, s.Loc); ok && c.Start.After(s.st.Handled) {
			tr = trigger{kind: protocol.BackupKindWindow, deadline: c.End, window: c.Start}
			break
		}
		missed, ok := s.missed(p, now)
		if !ok || now.Sub(s.started) < time.Duration(p.CatchUpMinutes)*time.Minute {
			return trigger{}, false
		}
		tr = trigger{kind: protocol.BackupKindCatchUp, deadline: now.Add(missed.End.Sub(missed.Start)), window: missed.Start}
	}
	if reason := s.conditions(p); reason != "" {
		if reason != s.blocked {
			s.Log.Info("Sicherung fällig, wartet", "art", tr.kind, "grund", reason)
			s.blocked = reason
		}
		return trigger{}, false
	}
	s.blocked = ""
	if tr.orig == "" {
		tr.orig = tr.kind
	}
	// Unter derselben Sperre als laufend markieren, damit PauseForUpdate
	// nicht zwischen Entscheidung und Beginn durchrutscht.
	s.running, s.ended, s.runID, s.aborted = true, make(chan struct{}), "", false
	s.stop.Store("")
	if tr.kind == protocol.BackupKindResume {
		s.st.Resume = false
	}
	return tr, true
}

// missed liefert das letzte verpasste Fenster seit Handled und Since.
func (s *Service) missed(p protocol.BackupPolicy, now time.Time) (schedule.Occurrence, bool) {
	from := s.st.Handled
	if from.Before(s.st.Since) {
		from = s.st.Since
	}
	if from.IsZero() {
		return schedule.Occurrence{}, false
	}
	var out schedule.Occurrence
	found := false
	for _, o := range schedule.Occurrences(p.Windows, from, now, s.Loc) {
		if o.Start.After(s.st.Handled) && !o.Start.Before(s.st.Since) && !o.End.After(now) {
			out, found = o, true
		}
	}
	return out, found
}

// conditions prüft Akku und getaktete Verbindung (I14); leer heißt, es darf
// laufen.
func (s *Service) conditions(p protocol.BackupPolicy) string {
	return s.cond.check(s, p)
}

// condCache fragt Akku und Netz höchstens alle CondEvery ab; die Policy
// wertet jede Prüfung neu aus.
type condCache struct {
	mu               sync.Mutex
	at               time.Time
	battery, metered bool
}

func (c *condCache) check(s *Service, p protocol.BackupPolicy) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Echte Zeit: Die Abfrage soll selten sein, unabhängig von s.Now.
	if c.at.IsZero() || time.Since(c.at) >= s.CondEvery {
		c.at, c.battery, c.metered = time.Now(), false, false
		if s.OnBattery != nil {
			if on, err := s.OnBattery(); err == nil {
				c.battery = on
			}
		}
		if s.Metered != nil {
			if m, err := s.Metered(); err == nil {
				c.metered = m
			}
		}
	}
	switch {
	case c.battery:
		return ReasonBattery
	case c.metered && !p.Metered:
		return ReasonMetered
	}
	return ""
}

// run führt einen Lauf aus.
func (s *Service) run(ctx context.Context, tr trigger) {
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running, s.cancel, s.runID, s.aborted, s.prog = false, nil, "", false, nil
		close(s.ended)
		s.save()
		s.mu.Unlock()
	}()
	if s.Awake != nil {
		if release, err := s.Awake(); err != nil {
			s.Log.Warn("PC nicht wachgehalten", "err", err)
		} else {
			defer release()
		}
	}
	p, ok := s.Policy()
	if !ok {
		return
	}
	outcome := s.execute(rctx, p, tr)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if s.aborted && outcome.status != outcomeDone && outcome.status != outcomeHalted {
		// Cancel hat den Stand schon gesetzt; nichts davon wieder aufnehmen.
		s.st.Last, s.st.LastStatus = now, ReasonCancelled
		return
	}
	finish := func() {
		if !tr.window.IsZero() && tr.window.After(s.st.Handled) {
			s.st.Handled = tr.window
		}
		if tr.kind == protocol.BackupKindNow && !s.aborted {
			s.st.Requested, s.st.RequestedID = false, ""
		}
	}
	switch outcome.status {
	case outcomeDone, outcomeHalted:
		finish()
		s.st.Last, s.st.LastStatus = now, outcome.status
		if outcome.status == outcomeDone {
			s.st.LastDone, s.st.LastBytes = now, outcome.bytes
		}
	case outcomeStopped:
		switch outcome.reason {
		case ReasonWindowEnd, ReasonNoSpace:
			finish()
		case ReasonAgentUpdate:
			s.st.Resume, s.st.ResumeKind, s.st.ResumeDeadline, s.st.ResumeWindow = true, tr.orig, tr.deadline, tr.window
			s.st.ResumeID = tr.commandID
			if tr.kind == protocol.BackupKindNow {
				// Der Auftrag geht im fortgesetzten Lauf auf.
				s.st.Requested, s.st.RequestedID = false, ""
			}
		}
		s.st.Last, s.st.LastStatus = now, outcome.reason
	case outcomeRetry:
		s.st.NotBefore = now.Add(outcome.wait)
		if tr.kind == protocol.BackupKindResume {
			s.st.Resume = true
		}
	case outcomeFailed:
		s.st.NotBefore = now.Add(s.ErrorRetry)
		s.st.Last, s.st.LastStatus = now, "failed"
		if tr.kind == protocol.BackupKindNow {
			s.st.Requested, s.st.RequestedID = false, ""
		}
	case outcomeShutdown:
		// Der nächste Start beginnt im selben Fenster neu (S9).
		if tr.kind == protocol.BackupKindResume {
			s.st.Resume = true
		}
	}
}

// Ausgänge eines Laufs.
const (
	outcomeDone     = "done"
	outcomeHalted   = "halted"   // Höchstmenge erreicht (I23), Freigabe im Webinterface
	outcomeStopped  = "stopped"  // angehalten mit Grund
	outcomeRetry    = "retry"    // nicht begonnen, später erneut
	outcomeFailed   = "failed"   // Fehler
	outcomeShutdown = "shutdown" // Dienst beendet
)

type outcome struct {
	status string
	reason string
	wait   time.Duration
	bytes  int64 // Größe des fertigen Stands
}

func (s *Service) jitter(d time.Duration) time.Duration {
	return d + time.Duration(rand.Int64N(int64(d/5)+1))
}

// execute beginnt beim Server, erstellt die Snapshots und führt den Lauf aus.
func (s *Service) execute(ctx context.Context, p protocol.BackupPolicy, tr trigger) outcome {
	trig := protocol.BackupTriggerSchedule
	if tr.orig == protocol.BackupKindNow {
		trig = protocol.BackupTriggerNow
	}
	// Volumes und VMs vor dem Beginn: Beides kann dauern oder warten müssen,
	// ohne beim Server einen Platz zu belegen (I17).
	all, volErr := s.ListVolumes()
	hv, err := s.readHyperV(ctx, p)
	defer hv.release()
	if err != nil {
		if ctx.Err() != nil {
			return outcome{status: outcomeShutdown}
		}
		s.Log.Info("Sicherung wartet: Ein anderes Skript läuft noch, die VMs lassen sich nicht erheben")
		return outcome{status: outcomeRetry, wait: s.jitter(s.Retry)}
	}
	begin, err := s.Client.BackupBegin(ctx, protocol.BackupBeginRequest{PolicyVersion: p.Version, Trigger: trig, CommandID: tr.commandID})
	if err != nil {
		return s.beginFailed(ctx, err)
	}
	s.began(begin.RunID)
	log := s.Log.With("lauf", begin.RunID, "art", tr.kind)
	log.Info("Sicherung beginnt", "ende", tr.deadline, "höchstmenge", begin.LimitBytes, "letzter_stand", begin.LastManifest != "")
	end := func(status, reason, detail string, rep *backupjob.Report) {
		ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rep != nil && rep.Validate() != nil {
			rep = nil
		}
		if err := s.Client.BackupEnd(ectx, begin.RunID, protocol.BackupEndRequest{Status: status, Reason: reason, Detail: clip(detail, 500), Report: rep}); err != nil {
			log.Warn("Ende des Laufs nicht gemeldet", "err", err)
		}
	}

	if volErr != nil {
		end(protocol.BackupEndFailed, ReasonVSS, "Volumes: "+volErr.Error(), nil)
		return outcome{status: outcomeFailed}
	}
	var use []vss.Volume
	var skipped []string
	for _, v := range all {
		if v.Eligible() {
			use = append(use, v)
		} else {
			skipped = append(skipped, volumeName(v)+" ("+v.FS+", ohne Einhängepunkt)")
		}
	}
	s.createCheckpoints(ctx, hv, all)
	set, err := s.Snapshot(ctx, use, s.snapshotOptions(hv))
	if hv != nil && hv.host != nil {
		s.removeCheckpoints(ctx, hv.host, nil)
		if len(s.left) > 0 {
			hv.notes = append(hv.notes, fmt.Sprintf("Bei %d VMs ist der Prüfpunkt der Sicherung noch nicht gelöscht; der Agent versucht es alle %d Minuten erneut.", len(s.left), int(s.Retry.Minutes())))
		}
		hv.release()
	}
	if err != nil {
		if ctx.Err() != nil {
			reason := s.endReason()
			end(protocol.BackupEndAborted, reason, "", nil)
			return endedOutcome(reason)
		}
		var ve *vss.Error
		if errors.As(err, &ve) && ve.Busy() {
			end(protocol.BackupEndAborted, ReasonVSSBusy, err.Error(), nil)
			return outcome{status: outcomeRetry, wait: s.jitter(s.Retry)}
		}
		log.Error("Snapshot gescheitert", "err", err)
		end(protocol.BackupEndFailed, ReasonVSS, err.Error(), nil)
		return outcome{status: outcomeFailed}
	}
	base := backupjob.Report{Kind: tr.kind, VolumesSkipped: skipped}
	in := map[string]bool{}
	var vols []backupjob.Volume
	for _, sn := range set.Snapshots {
		in[sn.Volume.GUID] = true
		v := backupjob.Volume{GUID: sn.Volume.GUID, Label: sn.Volume.Label, Root: sn.Device}
		if len(v.Label) == 2 {
			v.Drive = v.Label[0]
		}
		vols = append(vols, v)
	}
	for _, v := range use {
		if !in[v.GUID] {
			base.VolumesSkipped = append(base.VolumesSkipped, volumeName(v)+" (von VSS nicht unterstützt)")
		}
	}
	if len(base.VolumesSkipped) > protocol.MaxReportList {
		base.VolumesSkipped = base.VolumesSkipped[:protocol.MaxReportList]
	}
	for _, w := range set.Writers {
		base.Writers = append(base.Writers, protocol.BackupWriter{Name: clip(w.Name, 256), ID: w.ID, State: w.State, Failure: w.Failure})
		if w.Failed() {
			log.Warn("Writer nicht sauber", "writer", w.Name, "zustand", w.State, "fehler", w.Failure)
		}
	}
	if len(base.Writers) > protocol.MaxReportWriters {
		base.Writers = base.Writers[:protocol.MaxReportWriters]
	}

	job := &backupjob.Job{
		Server: s.Client, Run: begin, PC: s.PC, Policy: p, Volumes: vols, FS: s.FS,
		Match: backupjob.MatchConfig{SystemDrive: s.SystemDrive, SystemDirs: p.SystemDirs, AgentDir: s.AgentDir},
		State: filepath.Join(s.State, "manifest"), Created: set.Created, Now: s.Now, Log: log, Base: base,
		Stop: s.stopFunc(p, tr), Progress: &backupjob.Progress{}, Background: s.Background,
	}
	if hv != nil {
		hv.attach(s, job, set, use, p.GuardianKey)
	}
	if s.ReadMS != nil {
		if items, err := s.ReadMS(); err != nil {
			log.Warn("Listen von Microsoft nicht lesbar", "err", err)
		} else {
			job.MSItems = items
		}
	}
	if s.ReadProfiles != nil {
		if pr, err := s.ReadProfiles(); err != nil {
			log.Warn("Nutzerprofile nicht lesbar", "err", err)
		} else {
			job.Match.Profiles = pr
		}
	}
	s.mu.Lock()
	s.prog = job.Progress
	s.mu.Unlock()
	var res backupjob.Result
	stopProgress := s.sendProgress(ctx, begin.RunID, job.Progress, log)
	stopExclusion := s.holdExclusion(ctx, begin.LastManifest == "", job.Progress.SetDefenderExclusion, log)
	s.Background(func() { res, err = job.Execute(ctx) })
	stopProgress()
	if cerr := set.Close(err == nil); cerr != nil {
		log.Warn("Snapshots freigeben", "err", cerr)
	}
	stopExclusion()
	rep := res.Report
	var se *backupjob.StopError
	var ae *client.APIError
	switch {
	case err == nil:
		log.Info("Sicherung fertig", "stand", res.Snapshot, "dateien", rep.Saved.Files, "bytes", rep.Saved.Bytes,
			"gelesen", rep.Read.Files, "übernommen", rep.Reused.Files, "hochgeladen", rep.Uploaded, "neu", rep.Stored, "sekunden", rep.Seconds)
		s.Main.Info("Sicherung fertig", "stand", res.Snapshot, "dateien", rep.Saved.Files, "hochgeladen", rep.Uploaded)
		return outcome{status: outcomeDone, bytes: rep.Saved.Bytes}
	case errors.As(err, &se):
		log.Info("Sicherung angehalten", "grund", se.Reason, "hochgeladen", rep.Uploaded)
		s.Main.Info("Sicherung angehalten", "grund", se.Reason)
		end(protocol.BackupEndAborted, se.Reason, "", &rep)
		return outcome{status: outcomeStopped, reason: se.Reason}
	case ctx.Err() != nil:
		reason := s.endReason()
		log.Info("Sicherung abgebrochen", "grund", reason)
		end(protocol.BackupEndAborted, reason, "", &rep)
		return endedOutcome(reason)
	case errors.As(err, &ae) && ae.Code == protocol.ErrCodeBackupLimit:
		// Der Server hat den Lauf schon als angehalten beendet (I23).
		log.Warn("Höchstmenge je Lauf erreicht, Freigabe im Webinterface nötig", "hochgeladen", rep.Uploaded)
		s.Main.Warn("Sicherung angehalten: Höchstmenge je Lauf erreicht")
		return outcome{status: outcomeHalted}
	case errors.As(err, &ae) && ae.Code == protocol.ErrCodeBackupNoSpace:
		log.Warn("Server hat keinen Platz mehr", "err", err)
		end(protocol.BackupEndAborted, ReasonNoSpace, "", &rep)
		return outcome{status: outcomeStopped, reason: ReasonNoSpace}
	case errors.As(err, &ae) && (ae.Code == protocol.ErrCodeBackupRun || ae.Code == protocol.ErrCodeBackupBusy):
		// Server neu gestartet oder beendet sich: neu beginnen.
		log.Info("Lauf beim Server beendet, neuer Versuch folgt", "err", err)
		return outcome{status: outcomeRetry, wait: s.jitter(s.Retry)}
	default:
		log.Error("Sicherung gescheitert", "err", err)
		s.Main.Error("Sicherung gescheitert", "err", err)
		end(protocol.BackupEndFailed, ReasonError, err.Error(), &rep)
		return outcome{status: outcomeFailed}
	}
}

// sendProgress meldet den Stand des Laufs, bis die Rückgabe aufgerufen wird
// (E35). Er ist nur für die Anzeige: Ein Fehler hält den Lauf nie auf. Kennt
// der Server den Schritt oder den Lauf nicht (404), hören die Meldungen auf.
func (s *Service) sendProgress(ctx context.Context, run string, p *backupjob.Progress, log *slog.Logger) (stop func()) {
	every := s.ProgressEvery
	if every <= 0 {
		every = protocol.BackupProgressEvery
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sent := 0
		defer func() { log.Info("Fortschritt gemeldet", "meldungen", sent) }()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			st := p.Get()
			if st.Phase == "" {
				continue
			}
			err := s.Client.BackupProgress(ctx, run, st)
			if err == nil {
				sent++
				continue
			}
			if ctx.Err() != nil {
				return
			}
			log.Debug("Fortschritt nicht gemeldet", "err", err)
			var ae *client.APIError
			if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
				log.Info("Server nimmt keinen Fortschritt an, der Lauf geht ohne Meldungen weiter")
				return
			}
		}
	}()
	return func() { cancel(); <-done }
}

// beginFailed wertet eine Ablehnung zu Beginn aus.
func (s *Service) beginFailed(ctx context.Context, err error) outcome {
	if ctx.Err() != nil {
		return outcome{status: outcomeShutdown}
	}
	var ae *client.APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case protocol.ErrCodeBackupBusy:
			wait := s.Retry
			if ae.RetryAfter > 0 {
				wait = time.Duration(ae.RetryAfter) * time.Second
			}
			s.Log.Info("Server sichert gerade andere PCs, wartet", "erneut_in", wait)
			return outcome{status: outcomeRetry, wait: s.jitter(wait)}
		case protocol.ErrCodeBackupPolicy:
			s.Log.Info("Sicherungs-Policy veraltet, wartet auf die neue")
			return outcome{status: outcomeRetry, wait: time.Minute}
		case protocol.ErrCodeBackupNoSpace:
			s.Log.Warn("Server hat keinen Platz für neue Sicherungen (S10)")
			return outcome{status: outcomeRetry, wait: s.jitter(time.Hour)}
		}
	}
	s.Log.Warn("Sicherung nicht begonnen", "err", err)
	return outcome{status: outcomeRetry, wait: s.jitter(s.Retry)}
}

// stopFunc liefert die Prüfung, die der Lauf zwischen Dateien aufruft.
func (s *Service) stopFunc(p protocol.BackupPolicy, tr trigger) func() string {
	return func() string {
		if r, _ := s.stop.Load().(string); r != "" {
			return r
		}
		if !tr.deadline.IsZero() && !s.Now().Before(tr.deadline) {
			return ReasonWindowEnd
		}
		return s.conditions(p)
	}
}

func volumeName(v vss.Volume) string {
	if v.Label != "" {
		return v.Label
	}
	return "{" + v.GUID + "}"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !validTail(s) {
		s = s[:len(s)-1]
	}
	return s
}

func validTail(s string) bool { return strings.ToValidUTF8(s, "") == s }

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".service-*")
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

// Overview ist der Stand der Sicherung für das Symbol im Infobereich (E41).
type Overview struct {
	Enabled, Running, Stopping bool
	Progress                   protocol.BackupProgress
	// Goal sind die erwarteten Bytes: gezählt oder, wie im Webinterface, die
	// Größe des letzten Stands. 0: unbekannt.
	Goal           int64
	LastDone, Last time.Time
	LastStatus     string
	Next           time.Time
}

// Overview liefert den Stand, ohne auf den Lauf zu warten.
func (s *Service) Overview() Overview {
	p, ok := s.Policy()
	s.mu.Lock()
	defer s.mu.Unlock()
	o := Overview{Enabled: ok, Running: s.running, Stopping: s.running && s.aborted,
		LastDone: s.st.LastDone, Last: s.st.Last, LastStatus: s.st.LastStatus}
	if o.LastDone.IsZero() && o.LastStatus == outcomeDone {
		o.LastDone = o.Last // Stand eines Agents vor 0.10.3
	}
	if s.prog != nil {
		o.Progress = s.prog.Get()
		if o.Goal = o.Progress.Total.Bytes; o.Goal == 0 {
			o.Goal = s.st.LastBytes
		}
	}
	if ok {
		o.Next, _ = schedule.Next(p.Windows, s.Now(), s.Loc)
	}
	return o
}

// Status beschreibt den Stand für das Log und Tests.
func (s *Service) Status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("läuft=%v pause=%v angefordert=%v fortsetzen=%v erledigt=%s", s.running, s.paused, s.st.Requested, s.st.Resume, s.st.Handled.Format(time.RFC3339))
}
