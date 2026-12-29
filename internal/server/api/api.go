// Package api ist die Agent-API auf Port 8443.
//
// Jede Anfrage außer dem Beitritt verlangt ein gültiges Client-Zertifikat der
// eigenen CA. Zusätzlich prüft der Server bei jeder Anfrage die Sperrliste in
// der Datenbank, damit eine Sperre sofort wirkt.
package api

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/ca"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Server ist die Agent-API.
type Server struct {
	Store *store.Store
	CA    *ca.CA
	Log   *slog.Logger

	// Now liefert die aktuelle Zeit; Tests setzen eine eigene Uhr.
	Now func() time.Time
	// PollHold ist die Haltezeit beim Long-Polling.
	PollHold time.Duration
	// PollCheck ist der Abstand, in dem eine gehaltene Anfrage Sperre und
	// Datenbank erneut prüft. So wirken auch Aufträge und Sperren aus einem
	// anderen Prozess (Kommandozeile) ohne Benachrichtigung.
	PollCheck time.Duration
	// AllowOS entscheidet, welche Systeme beitreten dürfen.
	AllowOS func(protocol.OSInfo) error

	// Live verteilt Änderungen an das Webinterface; nil schaltet das ab.
	Live *live.Broker
	// Releases liefert Agent-Releases und Laufzeitpakete aus (M8); nil:
	// keine.
	Releases *releases.Repo
	// Backup nimmt Sicherungsläufe an (S7); nil: keine Sicherung, der
	// Upload-Weg antwortet repo_unavailable.
	Backup *backuprun.Service

	hub     *hub
	limiter *limiter
}

// New setzt die Standardwerte.
func New(st *store.Store, c *ca.CA, log *slog.Logger) *Server {
	return &Server{
		Store:     st,
		CA:        c,
		Log:       log,
		Now:       time.Now,
		PollHold:  protocol.PollHold,
		PollCheck: 5 * time.Second,
		AllowOS:   AllowWindows11x64,
		hub:       newHub(),
		limiter:   newLimiter(5, time.Minute, 30),
	}
}

// AllowWindows11x64 lässt nur Windows 11 x64 zu (E1).
func AllowWindows11x64(o protocol.OSInfo) error {
	if o.Family != "windows" || o.Arch != "amd64" {
		return fmt.Errorf("nur Windows 11 x64 zugelassen, gemeldet: %s/%s", o.Family, o.Arch)
	}
	if o.Build < 22000 {
		return fmt.Errorf("nur Windows 11 zugelassen, gemeldet: Build %d", o.Build)
	}
	return nil
}

// TLSConfig baut die TLS-Einstellungen für den Agent-Port. Client-Zertifikate
// sind optional, damit der Beitritt ohne Zertifikat möglich ist; alle anderen
// Pfade verlangen eines (requireAgent).
func (s *Server) TLSConfig(chain [][]byte, key crypto.Signer) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    s.CA.Pool(),
	}
}

// HTTPServer liefert einen http.Server mit passenden Zeitlimits.
func (s *Server) HTTPServer(addr string, tlsConf *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      s.PollHold + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
	}
}

// Handler liefert die Routen.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+protocol.PathEnroll, s.handleEnroll)
	mux.Handle("POST "+protocol.PathRenew, s.requireAgent(s.handleRenew))
	mux.Handle("POST "+protocol.PathHeartbeat, s.requireAgent(s.handleHeartbeat))
	mux.Handle("GET "+protocol.PathCommands, s.requireAgent(s.handleCommands))
	mux.Handle("POST "+protocol.PathAck, s.requireAgent(s.handleAck))
	mux.Handle("POST "+protocol.PathResult, s.requireAgent(s.handleResult))
	mux.Handle("POST "+protocol.PathInventory, s.requireAgent(s.handleInventory))
	mux.Handle("POST "+protocol.PathUpdates, s.requireAgent(s.handleUpdates))
	mux.Handle("POST "+protocol.PathAutoUpdate, s.requireAgent(s.handleAutoUpdate))
	mux.Handle("POST "+protocol.PathProgress, s.requireAgent(s.handleProgress))
	mux.Handle("GET "+protocol.PathPolicy, s.requireAgent(s.handlePolicy))
	mux.Handle("GET "+protocol.PathBackupPolicy, s.requireAgent(s.handleBackupPolicy))
	mux.Handle("POST "+protocol.PathBackupBegin, s.requireAgent(s.handleBackupBegin))
	mux.Handle("POST "+protocol.PathRestoreAllow, s.requireAgent(s.handleRestoreAllow))
	mux.Handle("POST "+protocol.PathBackupRuns+"/{run}/{step}", s.requireAgent(s.handleBackupStep))
	mux.Handle("GET "+protocol.PathBackupRestore+"/{job}/list", s.requireAgent(s.handleRestoreList))
	mux.Handle("GET "+protocol.PathBackupRestore+"/{job}/chunk/{hash}", s.requireAgent(s.handleRestoreChunk))
	mux.Handle("GET "+protocol.PathRelease+"/{kind}/{version}", s.requireAgent(s.handleReleaseManifest))
	mux.Handle("GET "+protocol.PathRelease+"/{kind}/{version}/file", s.requireAgent(s.handleReleaseFile))
	mux.Handle("GET "+protocol.PathKeyChanges, s.requireAgent(s.handleKeyChanges))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "unbekannter Pfad")
	})
	return mux
}

// Notify weckt gehaltene Anfragen des Agents, etwa nach einem neuen Auftrag
// oder einer Sperre.
func (s *Server) Notify(agentID string) { s.hub.notify(agentID) }

// ErrBackupOff: backup.* für einen PC ohne aktive Sicherung (E21).
var ErrBackupOff = errors.New("Sicherung für diesen PC nicht eingeschaltet oder Agent zu alt")

// Enqueue legt einen Auftrag an und weckt den Agent.
func (s *Server) Enqueue(ctx context.Context, a store.Actor, agentID string, name protocol.Name, params any, lifetime time.Duration) (string, error) {
	now := s.Now()
	c, err := protocol.NewCommand(protocol.NewID(), name, params, now, lifetime)
	if err != nil {
		return "", err
	}
	if err := CheckBackupCommand(ctx, s.Store, agentID, c); err != nil {
		return "", err
	}
	if err := s.Store.EnqueueJob(ctx, a, agentID, c, now); err != nil {
		return "", err
	}
	s.hub.notify(agentID)
	s.publish(agentID)
	return c.ID, nil
}

// Revoke sperrt den Agent und beendet seine gehaltenen Anfragen.
func (s *Server) Revoke(ctx context.Context, a store.Actor, agentID, reason string) error {
	if err := s.Store.RevokeAgent(ctx, a, agentID, reason, s.Now()); err != nil {
		return err
	}
	s.hub.notify(agentID)
	s.publish(agentID)
	return nil
}

// Agent-Kontext

type agentCtx struct {
	id       string
	serial   string
	notAfter time.Time
}

func (s *Server) requireAgent(next func(http.ResponseWriter, *http.Request, agentCtx)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			writeError(w, http.StatusUnauthorized, "certificate_required", "Client-Zertifikat erforderlich")
			return
		}
		leaf := r.TLS.VerifiedChains[0][0]
		ac := agentCtx{id: leaf.Subject.CommonName, serial: ca.SerialHex(leaf), notAfter: leaf.NotAfter}
		if !protocol.ValidAgentID(ac.id) {
			writeError(w, http.StatusForbidden, "unknown_certificate", "Zertifikat unbekannt")
			return
		}
		if err := s.Store.Authenticate(r.Context(), ac.serial, ac.id, s.Now()); err != nil {
			s.authError(w, r, ac, err)
			return
		}
		next(w, r, ac)
		// Jede Meldung des Agents kann die Live-Ansicht ändern; das lange
		// Warten auf Befehle (GET) nicht.
		if r.Method == http.MethodPost {
			s.publish(ac.id)
		}
	})
}

func (s *Server) publish(agentID string) {
	if s.Live != nil {
		s.Live.Publish(agentID)
	}
}

// handleProgress nimmt Fortschritt für die Live-Anzeige an. Gespeichert wird
// nur im Speicher und nur für Aufträge des Agents selbst.
func (s *Server) handleProgress(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var p protocol.Progress
	if !decode(w, r, protocol.MaxProgressBytes, &p) {
		return
	}
	if err := p.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	j, err := s.Store.GetJob(r.Context(), p.CommandID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && j.AgentID != ac.id) {
		writeError(w, http.StatusNotFound, "unknown_command", "Auftrag unbekannt")
		return
	}
	if err != nil {
		s.Log.Error("Fortschritt", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if s.Live != nil {
		s.Live.AddProgress(ac.id, p)
		// Kam das Ergebnis schon vor dieser Meldung, den Verlauf nachziehen.
		if j.Status == "done" || j.Status == "failed" {
			s.saveTimeline(r, p.CommandID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) authError(w http.ResponseWriter, r *http.Request, ac agentCtx, err error) {
	switch {
	case errors.Is(err, store.ErrRevoked):
		s.Log.Warn("gesperrter Agent abgewiesen", "agent", ac.id, "serial", ac.serial, "ip", clientIP(r))
		writeError(w, http.StatusForbidden, "revoked", "Zertifikat gesperrt")
	case errors.Is(err, store.ErrUnknownCert):
		s.Log.Warn("unbekanntes Zertifikat abgewiesen", "agent", ac.id, "serial", ac.serial, "ip", clientIP(r))
		writeError(w, http.StatusForbidden, "unknown_certificate", "Zertifikat unbekannt")
	default:
		s.Log.Error("Prüfung des Zertifikats", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
	}
}

// Handler

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limiter.allow(ip, s.Now()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "zu viele Beitrittsversuche")
		return
	}
	var req protocol.EnrollRequest
	if !decode(w, r, protocol.MaxEnrollBytes, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.AllowOS(req.OS); err != nil {
		s.Log.Warn("Beitritt abgelehnt: System nicht zugelassen", "ip", ip, "hostname", req.Hostname, "err", err)
		writeError(w, http.StatusForbidden, "os_not_allowed", err.Error())
		return
	}
	now := s.Now()
	id, cert, err := s.Store.Enroll(r.Context(), req.Token, req, ip, func(agentID string) (*x509.Certificate, error) {
		return s.CA.SignAgent(req.CSR, agentID, now)
	}, now)
	switch {
	case errors.Is(err, store.ErrTokenInvalid):
		s.Log.Warn("Beitritt abgelehnt: Token ungültig", "ip", ip, "hostname", req.Hostname)
		writeError(w, http.StatusForbidden, "token_invalid", "Token ungültig, abgelaufen oder verbraucht")
		return
	case err != nil:
		s.Log.Warn("Beitritt gescheitert", "ip", ip, "err", err)
		writeError(w, http.StatusBadRequest, "enroll_failed", "Beitritt gescheitert")
		return
	}
	s.Log.Info("Agent beigetreten", "agent", id, "hostname", req.Hostname, "ip", ip)
	s.publish(id) // offene Seiten: neuer PC, Token benutzt
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{AgentID: id, Certificate: cert.Raw, CA: s.CA.Cert.Raw})
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	now := s.Now()
	if ac.notAfter.Sub(now) > ca.RenewBefore {
		writeError(w, http.StatusConflict, "too_early", "Erneuerung erst ab 30 Tagen Restlaufzeit")
		return
	}
	var req protocol.RenewRequest
	if !decode(w, r, protocol.MaxEnrollBytes, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	cert, err := s.CA.SignAgent(req.CSR, ac.id, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr", err.Error())
		return
	}
	if err := s.Store.AddCertificate(r.Context(), ac.id, cert, clientIP(r), now); err != nil {
		s.Log.Error("Erneuerung speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	s.Log.Info("Zertifikat erneuert", "agent", ac.id, "serial", ca.SerialHex(cert))
	writeJSON(w, http.StatusOK, protocol.RenewResponse{Certificate: cert.Raw})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var h protocol.Heartbeat
	if !decode(w, r, protocol.MaxRequestBytes, &h) {
		return
	}
	if err := h.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	now := s.Now()
	if err := s.Store.Heartbeat(r.Context(), ac.id, h, clientIP(r), now); err != nil {
		s.Log.Error("Heartbeat speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	v := s.policyVersions(r.Context(), ac.id)
	writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{ServerTime: now.UTC(), PolicyVersion: v.policy, BackupPolicyVersion: v.backup})
}

// policyFor löst die Policy des Agents auf.
func (s *Server) policyFor(ctx context.Context, agentID string) (protocol.Policy, error) {
	e, err := policy.ForAgent(ctx, s.Store, agentID, s.Now())
	return e.Policy, err
}

// versions sind die Versionen von Policy und Sicherungs-Policy, die der
// Server dem Agent nennt.
type versions struct {
	policy string
	backup string
	failed bool
}

// policyVersions liefert beide Versionen. Bei einem Fehler sind beide leer
// und failed gesetzt: Der Agent behält dann seine Policy. Eine leere
// Version der Sicherung heißt für ihn „aus“; das ist hier gewollt, denn
// ohne aufgelöste Einstellung nimmt der Server auch keine Sicherung an.
func (s *Server) policyVersions(ctx context.Context, agentID string) versions {
	a, err := s.Store.GetAgent(ctx, agentID)
	var d policy.Data
	if err == nil {
		d, err = policy.Load(ctx, s.Store)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Error("Policy auflösen", "agent", agentID, "err", err)
		}
		return versions{failed: true}
	}
	return versions{policy: d.For(a, s.Now()).Policy.Version, backup: d.BackupFor(a).Version()}
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	p, err := s.policyFor(r.Context(), ac.id)
	if err != nil {
		s.Log.Error("Policy auflösen", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// handleBackupPolicy liefert die Sicherungs-Policy, aber nur, wenn die
// Sicherung für den PC aktiv ist (I5, E21). Sonst bekommt der Agent 404 mit
// backup_off und sichert nichts.
func (s *Server) handleBackupPolicy(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	b, err := policy.BackupForAgent(r.Context(), s.Store, ac.id)
	if err != nil {
		s.Log.Error("Sicherungs-Policy auflösen", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if !b.Active() {
		writeError(w, http.StatusNotFound, "backup_off", "Sicherung für diesen PC nicht eingeschaltet")
		return
	}
	writeJSON(w, http.StatusOK, b.Policy)
}

// PolicyChanged weckt alle wartenden Agents, damit sie eine geänderte
// Policy sofort holen.
func (s *Server) PolicyChanged() { s.hub.notifyAll() }

func (s *Server) handleCommands(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	ctx := r.Context()
	ip := clientIP(r)
	wake, release := s.hub.subscribe(ac.id)
	defer release()
	hold := time.NewTimer(s.PollHold)
	defer hold.Stop()
	tick := time.NewTicker(s.PollCheck)
	defer tick.Stop()

	if err := s.Store.Touch(ctx, ac.id, ip, s.Now()); err != nil {
		s.Log.Error("letzten Kontakt speichern", "agent", ac.id, "err", err)
	}
	version := s.policyVersions(ctx, ac.id)
	for {
		cmds, err := s.Store.NextCommands(ctx, ac.id, protocol.MaxCommandsPerPoll, s.Now())
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Error("Befehle lesen", "agent", ac.id, "err", err)
				writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
			}
			return
		}
		if len(cmds) > 0 {
			writeJSON(w, http.StatusOK, protocol.PollResponse{Commands: cmds, PolicyVersion: version.policy, BackupPolicyVersion: version.backup})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-hold.C:
			v := s.policyVersions(ctx, ac.id)
			writeJSON(w, http.StatusOK, protocol.PollResponse{Commands: []protocol.Command{}, PolicyVersion: v.policy, BackupPolicyVersion: v.backup})
			return
		case <-wake:
			// Geänderte Policy oder Sicherung: sofort antworten, damit der
			// Agent sie holt oder die Sicherung abschaltet.
			if v := s.policyVersions(ctx, ac.id); !v.failed && v != version {
				writeJSON(w, http.StatusOK, protocol.PollResponse{Commands: []protocol.Command{}, PolicyVersion: v.policy, BackupPolicyVersion: v.backup})
				return
			}
		case <-tick.C:
		}
		// Nach jedem Aufwachen die Sperre erneut prüfen: Ein gesperrter Agent
		// darf auch über eine schon offene Anfrage nichts mehr erhalten.
		if err := s.Store.Authenticate(ctx, ac.serial, ac.id, s.Now()); err != nil {
			s.authError(w, r, ac, err)
			return
		}
	}
}

func (s *Server) handleAck(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var a protocol.Ack
	if !decode(w, r, protocol.MaxRequestBytes, &a) {
		return
	}
	if err := a.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	err := s.Store.Ack(r.Context(), ac.id, a, s.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "unknown_command", "Auftrag unbekannt")
		return
	case err != nil:
		s.Log.Error("Rückmeldung speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if a.Status == protocol.AckRejected {
		s.Log.Warn("Agent hat Befehl abgelehnt", "agent", ac.id, "command", a.CommandID, "code", a.Error, "detail", a.Detail)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var res protocol.Result
	if !decode(w, r, protocol.MaxResultBytes, &res) {
		return
	}
	if err := res.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	var err error
	if res.Trigger == protocol.TriggerSchedule {
		err = s.Store.SaveScheduledResult(r.Context(), ac.id, res)
	} else {
		err = s.Store.SaveResult(r.Context(), ac.id, res)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "unknown_command", "Auftrag unbekannt")
		return
	case err != nil:
		s.Log.Error("Ergebnis speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	s.saveTimeline(r, res.CommandID)
	w.WriteHeader(http.StatusNoContent)
}

// saveTimeline hält den Fortschritt im Lauf fest, damit der Bericht den
// Verlauf auch nach einem Neustart des Servers zeigt.
func (s *Server) saveTimeline(r *http.Request, commandID string) {
	if s.Live == nil {
		return
	}
	if err := s.Store.SetRunTimeline(r.Context(), commandID, s.Live.Progress(commandID)); err != nil {
		s.Log.Warn("Verlauf speichern", "auftrag", commandID, "err", err)
	}
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var inv protocol.Inventory
	if !decode(w, r, protocol.MaxInventoryBytes, &inv) {
		return
	}
	if err := inv.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	// Eine Uhr weit in der Zukunft würde jeden späteren Stand blockieren.
	if inv.CollectedAt.After(s.Now().Add(time.Hour)) {
		writeError(w, http.StatusBadRequest, "invalid_request", "collected_at liegt in der Zukunft")
		return
	}
	saved, err := s.Store.SaveInventory(r.Context(), ac.id, inv)
	if err != nil {
		s.Log.Error("Inventar speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if saved {
		s.Log.Info("Inventar gespeichert", "agent", ac.id, "pakete", len(inv.Packages), "stand", inv.CollectedAt)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleUpdates nimmt den Stand der Suche nach Windows-Updates an (E34).
func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var st protocol.UpdateStatus
	if !decode(w, r, protocol.MaxUpdatesBytes, &st) {
		return
	}
	err := st.Validate()
	if err == nil && st.TriedAt.After(s.Now().Add(time.Hour)) {
		// Eine Uhr weit in der Zukunft würde jeden späteren Stand blockieren.
		err = errors.New("tried_at liegt in der Zukunft")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	saved, err := s.Store.SaveUpdateStatus(r.Context(), ac.id, st)
	if err != nil {
		s.Log.Error("Stand der Windows-Update-Suche speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if saved {
		s.Log.Info("Stand der Windows-Update-Suche gespeichert", "agent", ac.id, "updates", len(st.Updates), "fehler", st.Error)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAutoUpdate nimmt den Zustand der automatischen Installation von
// Windows an (E36).
func (s *Server) handleAutoUpdate(w http.ResponseWriter, r *http.Request, ac agentCtx) {
	var st protocol.AutoUpdateStatus
	if !decode(w, r, protocol.MaxAutoUpdateBytes, &st) {
		return
	}
	if err := st.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.Store.SaveAutoUpdate(r.Context(), ac.id, st); err != nil {
		s.Log.Error("Zustand der automatischen Installation speichern", "agent", ac.id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "interner Fehler")
		return
	}
	if st.State == protocol.AutoUpdateFailed {
		s.Log.Warn("Automatische Installation von Windows nicht abgeschaltet", "agent", ac.id, "detail", st.Detail)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Hilfsfunktionen

func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_request", "Content-Type muss application/json sein")
		return false
	}
	if err := protocol.DecodeStrict(http.MaxBytesReader(w, r.Body, limit), v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "JSON ungültig: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.APIError{Code: code, Message: msg})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
