package tray

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Collector verfolgt, was der Agent tut, und stellt daraus den Status
// zusammen. Er hängt nur an vorhandenen Meldungen; fällt er aus, arbeitet
// der Agent weiter.
type Collector struct {
	Path    string // letzter Lauf, state\tray.json
	Version string
	LogPath string // agent.log für die technischen Einzelheiten
	Log     *slog.Logger
	Now     func() time.Time
	Loc     *time.Location

	// Quellen im Agent. Nil: unbekannt.
	Busy          func() bool // ein Auftrag oder eine Prüfung läuft
	Updating      func() bool
	Backup        func() Backup
	NextWindow    func() time.Time
	RebootPending func() (bool, error)
	Policy        func() protocol.Policy
	Inventory     func() protocol.Inventory
	Updates       func() protocol.UpdateStatus
	Defender      func() *protocol.DefenderStatus

	mu      sync.Mutex
	task    *Task
	last    *LastRun
	failing bool
	contact time.Time
	pending bool      // Neustart ausstehend, höchstens alle slowEvery gefragt
	slowAt  time.Time // letzte Abfrage dazu
	samples []sample
}

const (
	// offlineAfter: So lange darf der Server weg sein, etwa für sein eigenes
	// Update, bevor das Symbol es zeigt. Jede Anfrage an ihn dauert höchstens
	// etwa eine Minute.
	offlineAfter = 3 * time.Minute
	slowEvery    = 30 * time.Second
	logLines     = 30
	logBytes     = 32 << 10
	maxLogLine   = 400
	// Restzeit wie im Webinterface: Mittel über 5 Minuten, vorher 2 Minuten
	// lang keine Aussage.
	remainWindow = 5 * time.Minute
	remainAfter  = 2 * time.Minute
	sampleEvery  = 5 * time.Second
)

type sample struct {
	at   time.Time
	done int64
}

// Open lädt den letzten Lauf. Eine unlesbare Datei gilt als leer, sie ist nur
// Anzeige.
func (c *Collector) Open() {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Loc == nil {
		c.Loc = time.Local
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	c.contact = time.Time{}
	b, err := os.ReadFile(c.Path)
	if err != nil {
		return
	}
	var r LastRun
	if json.Unmarshal(b, &r) == nil && !r.Started.IsZero() {
		c.last = &r
	}
}

func (c *Collector) save(r LastRun) {
	b, err := json.Marshal(r)
	if err == nil {
		tmp := c.Path + ".neu"
		if err = os.MkdirAll(filepath.Dir(c.Path), 0o700); err == nil {
			if err = os.WriteFile(tmp, b, 0o600); err == nil {
				err = os.Rename(tmp, c.Path)
			}
		}
	}
	if err != nil {
		c.Log.Warn("Letzter Lauf für das Symbol nicht gespeichert", "err", err)
	}
}

// Watch verfolgt die Aufträge, die durch exec laufen.
func (c *Collector) Watch(exec jobs.Executor) jobs.Executor { return watched{c, exec} }

type watched struct {
	c    *Collector
	exec jobs.Executor
}

func (w watched) Execute(ctx context.Context, cmd protocol.Command, params any) jobs.Outcome {
	w.c.begin(cmd, params)
	out := w.exec.Execute(ctx, cmd, params)
	// Endet der Dienst mitten im Lauf, bleibt er ohne Ergebnis: Nach einem
	// Neustart geht er weiter, sonst gilt er als unterbrochen.
	w.c.end(cmd, out, ctx.Err() == nil)
	return out
}

func (c *Collector) begin(cmd protocol.Command, params any) {
	t := &Task{Name: cmd.Name}
	switch p := params.(type) {
	case *protocol.PackageParams:
		if p != nil {
			t.Target = c.programName(p.ID)
		}
	case *protocol.SoftwareRemoveParams:
		if p != nil {
			t.Target = c.programName(p.Entry)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.task = t
	if cmd.Name == protocol.CmdRunNow && (c.last == nil || c.last.ID != cmd.ID) {
		c.last = &LastRun{ID: cmd.ID, Started: c.Now().UTC()}
		c.save(*c.last)
	}
}

func (c *Collector) end(cmd protocol.Command, out jobs.Outcome, finished bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.task, c.slowAt = nil, time.Time{} // danach kann ein Neustart anstehen
	if cmd.Name != protocol.CmdRunNow || !finished || c.last == nil {
		return
	}
	c.last.Finished, c.last.OK, c.last.Error, c.last.Detail = c.Now().UTC(), out.Status == protocol.AckDone, out.Error, clip(out.Detail, 600)
	c.save(*c.last)
}

// programName ist der Anzeigename zu einer Kennung; ohne Eintrag im Inventar
// die Kennung selbst, sofern sie kein Registry-Schlüssel ist.
func (c *Collector) programName(id string) string {
	if c.Inventory != nil {
		for _, p := range c.Inventory().Packages {
			if strings.EqualFold(p.ID, id) && p.Name != "" {
				return p.Name
			}
		}
	}
	if protocol.ValidPackageID(id) {
		return id
	}
	return ""
}

// Progress verfolgt die Schritte des laufenden Auftrags.
func (c *Collector) Progress(p protocol.Progress) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.task
	if t == nil {
		return
	}
	switch p.Kind {
	case protocol.ProgressPartStart:
		t.Part, t.Package, t.Index, t.Total = p.Part, "", 0, 0
	case protocol.ProgressPartDone, protocol.ProgressPkgDone:
		t.Package, t.Index, t.Total = "", 0, 0
	case protocol.ProgressPkgStart:
		t.Package, t.Index, t.Total = p.Name, p.Index, p.Total
		if t.Package == "" {
			t.Package = p.Package
		}
	}
}

// Contact meldet jeden Kontakt zum Server, ok oder gescheitert.
func (c *Collector) Contact(ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failing = !ok
	if ok {
		c.contact = c.Now()
	}
}

// Status liefert den Text für das Symbol, mit technischen Einzelheiten nur,
// wenn die Policy es erlaubt.
func (c *Collector) Status() Status { return Render(c.snapshot()) }

func (c *Collector) snapshot() Snapshot {
	now := c.Now()
	s := Snapshot{Now: now, Loc: c.Loc, Version: c.Version}
	if c.Backup != nil {
		s.Backup = c.Backup()
	}
	if c.NextWindow != nil {
		s.NextWindow = c.NextWindow()
	}
	s.Updating = c.Updating != nil && c.Updating()
	busy := c.Busy != nil && c.Busy()

	c.mu.Lock()
	if c.task != nil {
		t := *c.task
		s.Task = &t
	}
	s.Checking = busy && c.task == nil && !s.Updating
	if c.last != nil {
		r := *c.last
		s.LastRun = &r
	}
	s.LastContact = c.contact
	s.Connected = !c.contact.IsZero() && (!c.failing || now.Sub(c.contact) < offlineAfter)
	if c.RebootPending != nil && (c.slowAt.IsZero() || now.Sub(c.slowAt) >= slowEvery || now.Before(c.slowAt)) {
		c.slowAt = now
		if p, err := c.RebootPending(); err == nil {
			c.pending = p
		}
	}
	s.RebootPending = c.pending
	s.Backup.Remaining = c.remaining(s.Backup, now)
	c.mu.Unlock()

	if c.Policy != nil && c.Policy().Tray == protocol.TrayDetails {
		c.addDetails(&s)
	}
	return s
}

// remaining schätzt die Restzeit der Sicherung aus dem Tempo der letzten
// Minuten.
func (c *Collector) remaining(b Backup, now time.Time) time.Duration {
	if !b.Running || b.Progress.Phase != protocol.BackupPhaseFiles || b.Goal <= 0 {
		c.samples = nil
		return 0
	}
	if n := len(c.samples); n > 0 && b.Progress.Done.Bytes < c.samples[n-1].done {
		c.samples = nil // neuer Lauf
	}
	if n := len(c.samples); n == 0 || now.Sub(c.samples[n-1].at) >= sampleEvery {
		c.samples = append(c.samples, sample{now, b.Progress.Done.Bytes})
	}
	for len(c.samples) > 1 && now.Sub(c.samples[1].at) >= remainWindow {
		c.samples = c.samples[1:]
	}
	first := c.samples[0]
	span, did, left := now.Sub(first.at), b.Progress.Done.Bytes-first.done, b.Goal-b.Progress.Done.Bytes
	if span < remainAfter || did <= 0 || left <= 0 {
		return 0
	}
	return time.Duration(float64(left) / float64(did) * float64(span))
}

func (c *Collector) addDetails(s *Snapshot) {
	s.Details = true
	pol := c.Policy()
	if c.Inventory != nil {
		for _, p := range c.Inventory().Packages {
			if p.Source != protocol.SourceWinget || !p.UpdateAvailable || p.NotUpdatable() {
				continue
			}
			if ex, _ := pol.Excluded(protocol.ExclusionPackage, p.ID, s.Now); ex {
				continue
			}
			s.Programs = append(s.Programs, strings.TrimSpace(p.Name+" "+p.AvailableVersion))
		}
	}
	if c.Updates != nil {
		for _, u := range c.Updates().Updates {
			if ex, _ := pol.ExcludedUpdate(u, s.Now); ex || u.Skipped != "" {
				continue
			}
			s.Windows = append(s.Windows, clip(u.Title, 100))
		}
	}
	if c.Defender != nil {
		s.Defender = c.Defender()
	}
	s.Log = tail(c.LogPath)
}

// tail liest die letzten Zeilen einer Logdatei.
func tail(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	from := max(0, st.Size()-logBytes)
	b, err := io.ReadAll(io.NewSectionReader(f, from, st.Size()-from))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\n")
	if from > 0 && len(lines) > 1 {
		lines = lines[1:] // angefangene Zeile
	}
	lines = lines[max(0, len(lines)-logLines):]
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l = strings.TrimSpace(strings.ToValidUTF8(l, "")); l != "" {
			out = append(out, clip(l, maxLogLine))
		}
	}
	return out
}
