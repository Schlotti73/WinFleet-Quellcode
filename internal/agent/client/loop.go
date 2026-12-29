package client

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RenewBefore ist die Restlaufzeit, ab der der Agent sein Zertifikat
// erneuert. Sie entspricht der Schwelle des Servers.
const RenewBefore = 30 * 24 * time.Hour

// Inbox nimmt Befehle entgegen. Record muss die Antwort dauerhaft speichern
// und einen angenommenen Befehl einreihen, bevor die Schleife dem Server
// antwortet. So führt auch ein Neustart zwischen Empfang und Antwort nichts
// doppelt aus.
type Inbox interface {
	// Known liefert die frühere Antwort auf eine Befehls-ID.
	Known(id string) (protocol.Ack, bool)
	// Record speichert die Antwort bis keepUntil. params ist bei
	// angenommenen Befehlen der dekodierte Parameter-Typ aus protocol.
	Record(c protocol.Command, params any, ack protocol.Ack, keepUntil time.Time) error
}

// PolicySync hält die lokale Kopie der Policy.
type PolicySync interface {
	// Version ist die Version der lokal gespeicherten Policy.
	Version() string
	// Sync holt und speichert die Policy des Servers. Ein Fehler hält die
	// Verbindung nicht an; die alte Policy gilt weiter.
	Sync(ctx context.Context, c *Client) error
}

// BackupSync hält die lokale Kopie der Sicherungs-Policy (I5).
type BackupSync interface {
	// Version ist die Version der lokal gespeicherten Sicherungs-Policy,
	// leer ohne Sicherung.
	Version() string
	// Sync holt und speichert die Sicherungs-Policy des Servers. Meldet der
	// Server backup_off, schaltet Sync die Sicherung ab.
	Sync(ctx context.Context, c *Client) error
	// Off verwirft die Sicherungs-Policy: Der Agent sichert nichts mehr.
	Off() error
}

// Loop hält die Verbindung zum Server.
type Loop struct {
	Client *Client
	Inbox  Inbox
	// State liefert den Zustand für den Heartbeat.
	State func() protocol.Heartbeat
	// SaveIdentity speichert ein erneuertes Zertifikat.
	SaveIdentity func(*Identity) error
	// Policy gleicht die lokale Policy ab, wenn der Server eine andere
	// Version meldet. Nil: kein Abgleich.
	Policy PolicySync
	// Backup gleicht die Sicherungs-Policy ab. Nil: Dieser Agent sichert
	// nie und fragt nie danach.
	Backup BackupSync
	// OnContact läuft nach jedem angenommenen Heartbeat. Ein frisch
	// aktualisierter Agent bestätigt damit seine Version (M8).
	OnContact func()
	// AfterHeartbeat läuft nach jedem angenommenen Heartbeat mit
	// Verbindung, etwa um den Vermerk für original zu melden (S17).
	AfterHeartbeat func(context.Context)
	// OnStep läuft nach jeder Runde mit dem Server, ok oder gescheitert (für
	// das Symbol im Infobereich, E41).
	OnStep func(ok bool)
	Log    *slog.Logger
	Now    func() time.Time

	HeartbeatEvery time.Duration
	MinBackoff     time.Duration
	MaxBackoff     time.Duration

	failures int
	lastHB   time.Time
}

func (l *Loop) defaults() {
	if l.Now == nil {
		l.Now = time.Now
	}
	if l.Log == nil {
		l.Log = slog.Default()
	}
	if l.HeartbeatEvery == 0 {
		l.HeartbeatEvery = 5 * time.Minute
	}
	if l.MinBackoff == 0 {
		l.MinBackoff = time.Second
	}
	if l.MaxBackoff == 0 {
		l.MaxBackoff = 5 * time.Minute
	}
	if l.Inbox == nil {
		l.Inbox = NewMemoryInbox(nil)
	}
}

// Run läuft, bis ctx endet oder der Server das Zertifikat sperrt (ErrRevoked).
func (l *Loop) Run(ctx context.Context) error {
	l.defaults()
	for ctx.Err() == nil {
		err := l.step(ctx)
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if l.OnStep != nil {
				l.OnStep(false)
			}
			l.failures++
			d := l.backoff()
			l.Log.Warn("Verbindung zum Server gestört", "err", err, "erneut_in", d.Round(time.Millisecond))
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
			continue
		}
		if l.OnStep != nil {
			l.OnStep(true)
		}
		l.failures = 0
	}
	return ctx.Err()
}

// backoff wächst exponentiell bis MaxBackoff. Der Zufallsanteil verhindert,
// dass nach einem Serverausfall alle PCs gleichzeitig kommen.
func (l *Loop) backoff() time.Duration {
	d := l.MinBackoff
	for i := 1; i < l.failures && d < l.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, l.MaxBackoff)
	return d/2 + rand.N(d/2+1)
}

func (l *Loop) step(ctx context.Context) error {
	now := l.Now()
	if id := l.Client.Identity(); id.Cert.NotAfter.Sub(now) < RenewBefore {
		if err := l.Client.Renew(ctx, l.SaveIdentity); err != nil {
			// Kein Abbruch: Das alte Zertifikat gilt noch, nächster Versuch
			// beim nächsten Schritt.
			l.Log.Warn("Erneuerung des Zertifikats gescheitert", "err", err, "gültig_bis", id.Cert.NotAfter)
			if errors.Is(err, ErrRevoked) {
				return err
			}
		} else {
			l.Log.Info("Zertifikat erneuert", "gültig_bis", l.Client.Identity().Cert.NotAfter)
		}
	}
	if l.State != nil && now.Sub(l.lastHB) >= l.HeartbeatEvery {
		r, err := l.Client.Heartbeat(ctx, l.State())
		if err != nil {
			return err
		}
		l.lastHB = now
		if l.OnContact != nil {
			l.OnContact()
		}
		if l.OnStep != nil {
			l.OnStep(true) // nicht erst nach dem ersten Warten auf Befehle
		}
		if l.AfterHeartbeat != nil {
			l.AfterHeartbeat(ctx)
		}
		if skew := r.ServerTime.Sub(now); skew > 5*time.Minute || skew < -5*time.Minute {
			l.Log.Warn("Uhr weicht stark vom Server ab", "abweichung", skew.Round(time.Second))
		}
		l.syncPolicy(ctx, r.PolicyVersion)
		l.syncBackup(ctx, r.PolicyVersion, r.BackupPolicyVersion)
	}
	r, err := l.Client.Poll(ctx)
	if err != nil {
		return err
	}
	l.syncPolicy(ctx, r.PolicyVersion)
	l.syncBackup(ctx, r.PolicyVersion, r.BackupPolicyVersion)
	for _, c := range r.Commands {
		if err := l.receive(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func (l *Loop) syncPolicy(ctx context.Context, remote string) {
	if l.Policy == nil || remote == "" || remote == l.Policy.Version() {
		return
	}
	if err := l.Policy.Sync(ctx, l.Client); err != nil && ctx.Err() == nil {
		l.Log.Warn("Policy nicht übernommen, die bisherige gilt weiter", "err", err)
	}
}

// syncBackup schaltet die Sicherung ab, wenn der Server keine Version mehr
// nennt, und holt sonst eine geänderte Sicherungs-Policy. Ohne Version
// fragt der Agent nie danach (E21).
func (l *Loop) syncBackup(ctx context.Context, policyVersion, remote string) {
	if l.Backup == nil {
		return
	}
	local := l.Backup.Version()
	switch {
	case protocol.BackupOff(policyVersion, remote):
		if local == "" {
			return
		}
		if err := l.Backup.Off(); err != nil {
			l.Log.Error("Sicherungs-Policy nicht verworfen", "err", err)
		}
	case remote == "" || remote == local:
	default:
		if err := l.Backup.Sync(ctx, l.Client); err != nil && ctx.Err() == nil {
			l.Log.Warn("Sicherungs-Policy nicht übernommen, die bisherige gilt weiter", "err", err)
		}
	}
}

// receive validiert einen Befehl selbst und meldet das Ergebnis. Jede ID wird
// nur einmal ausgeführt; eine erneute Zustellung bekommt dieselbe Antwort.
func (l *Loop) receive(ctx context.Context, c protocol.Command) error {
	now := l.Now()
	if prev, ok := l.Inbox.Known(c.ID); ok {
		return l.Client.Ack(ctx, prev)
	}
	params, err := c.Validate(now)
	var ack protocol.Ack
	switch {
	case err == nil:
		ack = protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}
	case errors.Is(err, protocol.ErrExpired):
		ack = protocol.Ack{CommandID: c.ID, Status: protocol.AckExpired, Error: protocol.ErrCodeExpired}
	default:
		l.Log.Warn("Befehl abgelehnt", "id", c.ID, "name", string(c.Name), "err", err)
		ack = protocol.Ack{CommandID: c.ID, Status: protocol.AckRejected, Error: protocol.ErrorCode(err), Detail: clip(err.Error(), 500)}
	}
	if !protocol.ValidCommandID(c.ID) {
		// Ohne gültige ID kann der Server die Ablehnung keinem Auftrag
		// zuordnen; nur protokollieren.
		return nil
	}
	keep := c.ExpiresAt
	if keep.Before(now) || keep.Sub(now) > protocol.MaxCommandLifetime {
		keep = now.Add(protocol.MaxCommandLifetime)
	}
	if err := l.Inbox.Record(c, params, ack, keep); err != nil {
		// Ohne gespeicherte Antwort keine Antwort an den Server: Er stellt
		// den Befehl später erneut zu.
		return err
	}
	return l.Client.Ack(ctx, ack)
}

func clip(s string, n int) string {
	b := []rune(s)
	if len(b) <= n {
		return s
	}
	return string(b[:n])
}

// MemoryInbox hält Antworten nur im Speicher. Sie dient Tests und dem
// Konsolenmodus; der Dienst nutzt die dauerhafte Warteschlange aus jobs.
type MemoryInbox struct {
	mu     sync.Mutex
	m      map[string]memEntry
	handle func(protocol.Command, any)
}

type memEntry struct {
	ack   protocol.Ack
	until time.Time
}

// NewMemoryInbox ruft handle für jeden angenommenen Befehl genau einmal auf.
func NewMemoryInbox(handle func(protocol.Command, any)) *MemoryInbox {
	return &MemoryInbox{m: map[string]memEntry{}, handle: handle}
}

func (s *MemoryInbox) Known(id string) (protocol.Ack, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	return e.ack, ok
}

func (s *MemoryInbox) Record(c protocol.Command, params any, a protocol.Ack, until time.Time) error {
	s.mu.Lock()
	now := time.Now()
	for k, e := range s.m {
		if e.until.Before(now) {
			delete(s.m, k)
		}
	}
	s.m[c.ID] = memEntry{a, until}
	s.mu.Unlock()
	if a.Status == protocol.AckAccepted && s.handle != nil {
		s.handle(c, params)
	}
	return nil
}
