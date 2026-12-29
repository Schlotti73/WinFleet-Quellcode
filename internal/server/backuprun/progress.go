package backuprun

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Fortschritt laufender Sicherungen (E35), nur im Speicher. Die Zahlen des
// Agents kommen über Progress; hochgeladene Bytes zählt der Server selbst,
// darum zeigen auch Läufe älterer Agents Menge und Tempo.

const (
	speedWindow  = 2 * time.Minute // Mittel für das Tempo
	remainWindow = 5 * time.Minute // Mittel für die Restzeit
	remainAfter  = 2 * time.Minute // vorher springt die Restzeit zu stark
	sampleEvery  = 5 * time.Second
	minSpan      = 10 * time.Second // kürzer sagt ein Mittel nichts
)

type sample struct {
	at             time.Time
	done, read, up int64
}

// tracker hält den Stand eines Laufs. Eigene Sperre: run.mu ist während
// eines ganzen Uploads belegt, die Anzeige soll darauf nicht warten.
type tracker struct {
	mu       sync.Mutex
	cur      protocol.BackupProgress
	reported bool      // der Agent meldet Fortschritt
	at       time.Time // letzte Meldung des Agents
	phaseAt  time.Time // Beginn des Abschnitts
	up       int64
	stored   int64
	touched  time.Time // letzte Meldung oder letzter Upload
	samples  []sample
}

func (t *tracker) add(now time.Time) {
	t.touched = now
	if n := len(t.samples); n > 0 && now.Sub(t.samples[n-1].at) < sampleEvery {
		return
	}
	t.samples = append(t.samples, sample{at: now, done: t.cur.Done.Bytes, read: t.cur.Read, up: t.up})
	// Ein Messpunkt vor dem Fenster bleibt als Anfang des Mittels.
	for len(t.samples) > 1 && now.Sub(t.samples[1].at) >= remainWindow {
		t.samples = t.samples[1:]
	}
}

func (t *tracker) report(p protocol.BackupProgress, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.reported || p.Phase != t.cur.Phase {
		// Zählen und Lesen haben verschiedenes Tempo: Mittel neu beginnen.
		t.phaseAt, t.samples = now, nil
	}
	t.cur, t.reported, t.at = p, true, now
	t.add(now)
}

func (t *tracker) upload(bytes, stored int64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.up += bytes
	t.stored += stored
	t.add(now)
}

func (t *tracker) lastReport() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.at
}

// rate ist das Mittel in Byte je Sekunde über das Fenster, 0 ohne Aussage.
func (t *tracker) rate(now time.Time, window time.Duration, cur int64, of func(sample) int64) int64 {
	if len(t.samples) == 0 || now.Sub(t.touched) >= window {
		return 0 // nichts mehr gehört: kein altes Tempo zeigen
	}
	base := t.samples[0]
	for _, s := range t.samples[1:] {
		if now.Sub(s.at) < window {
			break
		}
		base = s
	}
	span := now.Sub(base.at)
	if span < minSpan || cur <= of(base) {
		return 0
	}
	return int64(float64(cur-of(base)) / span.Seconds())
}

// ActiveRun ist ein laufender Lauf für die Anzeige.
type ActiveRun struct {
	ID, AgentID string
	Trigger     string
	StartedAt   time.Time
	// First: Der PC hat noch keinen Stand. Before sind dann die in früheren
	// Läufen hochgeladenen Bytes.
	First  bool
	Before int64
	// Reported: Der Agent meldet Fortschritt (ab 0.10.1). Sonst gibt es nur
	// Uploaded, Stored und UploadRate.
	Reported bool
	protocol.BackupProgress
	// Goal sind die erwarteten Bytes, 0 wenn unbekannt; Estimated: geschätzt
	// mit der Größe des letzten Stands.
	Goal      int64
	Estimated bool

	Uploaded, Stored     int64
	ReadRate, UploadRate int64         // Byte je Sekunde, 0 ohne Aussage
	Remaining            time.Duration // 0 ohne Aussage
}

// Percent ist der Fortschritt, höchstens 99 bis zum Abschluss. ok ist
// falsch, wenn die Gesamtmenge unbekannt ist.
func (a ActiveRun) Percent() (p int, ok bool) {
	if !a.Reported || a.Phase == protocol.BackupPhaseCount || a.Goal <= 0 {
		return 0, false
	}
	if a.Phase == protocol.BackupPhaseCommit {
		return 99, true
	}
	return int(min(99, float64(a.Done.Bytes)/float64(a.Goal)*100)), true
}

// Progress nimmt eine Meldung des Agents an. Sie wartet nicht auf einen
// laufenden Upload und hält den Lauf am Leben, etwa während er vor der
// ersten Sicherung zählt.
func (s *Service) Progress(_ context.Context, agentID, runID string, p protocol.BackupProgress) error {
	s.mu.Lock()
	r := s.runs[runID]
	s.mu.Unlock()
	if r == nil || r.agent != agentID {
		return errUnknownRun
	}
	r.track.report(p, s.Now())
	return nil
}

// Active liefert die laufenden Sicherungen, die älteste zuerst. Es wartet
// weder auf Uploads noch auf das Repository.
func (s *Service) Active() []ActiveRun {
	now := s.Now()
	s.mu.Lock()
	runs := make([]*run, 0, len(s.runs))
	for _, r := range s.runs {
		runs = append(runs, r)
	}
	s.mu.Unlock()
	out := make([]ActiveRun, 0, len(runs))
	for _, r := range runs {
		out = append(out, r.view(now))
	}
	slices.SortFunc(out, func(a, b ActiveRun) int {
		if c := a.StartedAt.Compare(b.StartedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (r *run) view(now time.Time) ActiveRun {
	t := &r.track
	t.mu.Lock()
	defer t.mu.Unlock()
	a := ActiveRun{ID: r.id, AgentID: r.agent, Trigger: r.trigger, StartedAt: r.started, First: r.first, Before: r.before,
		Reported: t.reported, BackupProgress: t.cur, Uploaded: t.up, Stored: t.stored}
	a.UploadRate = t.rate(now, speedWindow, t.up, func(s sample) int64 { return s.up })
	if !t.reported {
		return a
	}
	a.ReadRate = t.rate(now, speedWindow, t.cur.Read, func(s sample) int64 { return s.read })
	if a.Goal = t.cur.Total.Bytes; a.Goal == 0 && r.lastSize > 0 {
		a.Goal, a.Estimated = r.lastSize, true
	}
	if left := a.Goal - t.cur.Done.Bytes; t.cur.Phase == protocol.BackupPhaseFiles && left > 0 && now.Sub(t.phaseAt) >= remainAfter {
		if v := t.rate(now, remainWindow, t.cur.Done.Bytes, func(s sample) int64 { return s.done }); v > 0 {
			a.Remaining = time.Duration(float64(left) / float64(v) * float64(time.Second))
		}
	}
	return a
}
