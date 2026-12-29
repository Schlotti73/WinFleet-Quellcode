package api

import (
	"sync"
	"time"
)

// hub weckt gehaltene Long-Polling-Anfragen eines Agents.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[chan struct{}]struct{}
}

func newHub() *hub { return &hub{subs: map[string]map[chan struct{}]struct{}{}} }

func (h *hub) subscribe(agentID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.subs[agentID] == nil {
		h.subs[agentID] = map[chan struct{}]struct{}{}
	}
	h.subs[agentID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs[agentID], ch)
		if len(h.subs[agentID]) == 0 {
			delete(h.subs, agentID)
		}
		h.mu.Unlock()
	}
}

func (h *hub) notify(agentID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[agentID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// notifyAll weckt alle wartenden Agents.
func (h *hub) notifyAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, subs := range h.subs {
		for ch := range subs {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// limiter begrenzt Beitrittsversuche je IP und insgesamt in einem festen
// Zeitfenster.
type limiter struct {
	mu       sync.Mutex
	perIP    int
	total    int
	window   time.Duration
	start    time.Time
	counts   map[string]int
	allCount int
}

func newLimiter(perIP int, window time.Duration, total int) *limiter {
	return &limiter{perIP: perIP, total: total, window: window, counts: map[string]int{}}
}

func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window {
		l.start = now
		l.counts = map[string]int{}
		l.allCount = 0
	}
	if l.counts[ip] >= l.perIP || l.allCount >= l.total {
		return false
	}
	l.counts[ip]++
	l.allCount++
	return true
}
