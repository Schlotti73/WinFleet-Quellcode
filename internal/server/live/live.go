// Package live verteilt Änderungen an PCs an offene Browser-Ansichten
// (Server-Sent Events) und hält den Fortschritt laufender Aufträge im
// Speicher. Nichts davon ist verbindlich: Nach einem Neustart des Servers
// fehlt der Fortschritt, das Ergebnis eines Auftrags steht in der Datenbank.
package live

import (
	"sort"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Grenzen, damit ein fehlerhafter Agent den Speicher nicht füllt. Ein
// winget-Lauf meldet je Paket die Liste vorab, Start, Ende und Wiederholungen;
// 1000 reichen für gut 300 Pakete.
const (
	maxEventsPerJob = 1000
	maxJobs         = 2000
	keepFor         = 6 * time.Hour
)

type job struct {
	agentID string
	events  []protocol.Progress
	updated time.Time
}

// Broker ist sicher für gleichzeitige Nutzung.
type Broker struct {
	mu   sync.Mutex
	subs map[string]map[chan struct{}]struct{}
	jobs map[string]*job
	now  func() time.Time
}

// New legt einen Broker an.
func New() *Broker {
	return &Broker{subs: map[string]map[chan struct{}]struct{}{}, jobs: map[string]*job{}, now: time.Now}
}

// Subscribe meldet Änderungen am Agent. Der Kanal hat Platz für eine
// Meldung; mehrere Änderungen fallen zusammen. cancel beendet das Abo.
func (b *Broker) Subscribe(agentID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	if b.subs[agentID] == nil {
		b.subs[agentID] = map[chan struct{}]struct{}{}
	}
	b.subs[agentID][ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs[agentID], ch)
		if len(b.subs[agentID]) == 0 {
			delete(b.subs, agentID)
		}
		b.mu.Unlock()
	}
}

// allAgents ist der Schlüssel der Abos auf alle PCs. Agent-IDs sind Hex,
// können also nie so heißen.
const allAgents = "*"

// SubscribeAll meldet Änderungen an jedem PC, etwa für Übersichtsseiten.
func (b *Broker) SubscribeAll() (<-chan struct{}, func()) { return b.Subscribe(allAgents) }

// Publish weckt alle Ansichten des Agents und alle Abos auf alle PCs.
func (b *Broker) Publish(agentID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, key := range []string{agentID, allAgents} {
		for ch := range b.subs[key] {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// PublishAll weckt die Abos auf alle PCs, wenn sich etwas ohne PC geändert
// hat, etwa der Stand des Server-Updates.
func (b *Broker) PublishAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs[allAgents] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// AddProgress speichert eine Meldung und weckt die Ansichten. Doppelte
// Nummern werden ignoriert, die Reihenfolge ergibt sich aus Seq.
func (b *Broker) AddProgress(agentID string, p protocol.Progress) {
	b.mu.Lock()
	now := b.now()
	j := b.jobs[p.CommandID]
	if j == nil {
		b.prune(now)
		j = &job{agentID: agentID}
		b.jobs[p.CommandID] = j
	}
	if j.agentID != agentID {
		b.mu.Unlock()
		return
	}
	dup := false
	for _, e := range j.events {
		if e.Seq == p.Seq {
			dup = true
			break
		}
	}
	if !dup && len(j.events) < maxEventsPerJob {
		j.events = append(j.events, p)
		sort.Slice(j.events, func(a, c int) bool { return j.events[a].Seq < j.events[c].Seq })
	}
	j.updated = now
	b.mu.Unlock()
	b.Publish(agentID)
}

// Progress liefert eine Kopie der Meldungen eines Auftrags.
func (b *Broker) Progress(commandID string) []protocol.Progress {
	b.mu.Lock()
	defer b.mu.Unlock()
	j := b.jobs[commandID]
	if j == nil {
		return nil
	}
	return append([]protocol.Progress(nil), j.events...)
}

// prune entfernt alte Aufträge; b.mu ist gehalten.
func (b *Broker) prune(now time.Time) {
	for id, j := range b.jobs {
		if now.Sub(j.updated) > keepFor {
			delete(b.jobs, id)
		}
	}
	for len(b.jobs) >= maxJobs {
		var oldest string
		var at time.Time
		for id, j := range b.jobs {
			if oldest == "" || j.updated.Before(at) {
				oldest, at = id, j.updated
			}
		}
		delete(b.jobs, oldest)
	}
}
