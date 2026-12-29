package store

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Agent ist ein beigetretener PC.
type Agent struct {
	ID             string
	Hostname       string
	Status         string
	OS             protocol.OSInfo
	AgentVersion   string
	RuntimeVersion string
	RebootPending  bool
	Busy           bool
	EnrolledAt     time.Time
	LastSeen       time.Time
	LastIP         string
	RevokedAt      time.Time
	GroupID        int64 // 0: keine Gruppe
	// Ab Agent 0.6.0.
	LoggedOnUsers int
	Deferrals     int
	NextWindow    time.Time
	PolicyVersion string
	// Defender ist der zuletzt gemeldete Stand (E20); nil vor E20.
	Defender *protocol.DefenderStatus
	// InventoryAt ist der Stand des Inventars, null ohne eines. Updates ist
	// die letzte Suche nach Windows-Updates (E34); nil vor Agent 0.10.0.
	InventoryAt time.Time
	Updates     *protocol.UpdateStatus
	// AutoUpdate ist der Zustand der automatischen Installation von Windows
	// (E36); nil vor Agent 0.10.1.
	AutoUpdate *protocol.AutoUpdateStatus
	// RestoreUntil ist das Ende des lokalen Vermerks aus restore-allow.
	RestoreUntil time.Time
}

const (
	StatusActive  = "active"
	StatusRevoked = "revoked"
)

// DefaultTokenTTL ist die Standardlaufzeit eines Beitritts-Tokens.
const DefaultTokenTTL = 24 * time.Hour

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// CreateEnrollmentToken legt ein einmaliges Token an und gibt es im Klartext
// zurück. In der Datenbank steht nur der Hash.
func (s *Store) CreateEnrollmentToken(ctx context.Context, a Actor, note string, ttl time.Duration, now time.Time) (string, time.Time, error) {
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return "", time.Time{}, errors.New("Token-Laufzeit muss zwischen 1 Sekunde und 7 Tagen liegen")
	}
	if len(note) > 200 {
		return "", time.Time{}, errors.New("Notiz zu lang")
	}
	tok := protocol.NewToken()
	exp := now.Add(ttl)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO enrollment_tokens(token_hash, note, created_at, created_by, expires_at) VALUES(?,?,?,?,?)`,
		tokenHash(tok), note, ms(now), a.User, ms(exp))
	if err != nil {
		return "", time.Time{}, err
	}
	id, _ := res.LastInsertId()
	if err := audit(ctx, tx, now, a, "token.create", fmt.Sprintf("token:%d", id), note); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, tx.Commit()
}

// SignFunc stellt das Zertifikat für eine neue Agent-ID aus.
type SignFunc func(agentID string) (*x509.Certificate, error)

// Enroll verbraucht das Token atomar, legt den Agent an und speichert sein
// Zertifikat. Scheitert ein Schritt, bleibt das Token unverbraucht.
func (s *Store) Enroll(ctx context.Context, token string, req protocol.EnrollRequest, ip string, sign SignFunc, now time.Time) (string, *x509.Certificate, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()

	var tokenID int64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM enrollment_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		tokenHash(token), ms(now)).Scan(&tokenID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrTokenInvalid
	}
	if err != nil {
		return "", nil, err
	}

	agentID := protocol.NewID()
	cert, err := sign(agentID)
	if err != nil {
		return "", nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agents(id, hostname, status, os_family, os_version, os_build, os_edition, os_arch,
		agent_version, enrolled_at, last_seen, last_ip) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		agentID, req.Hostname, StatusActive, req.OS.Family, req.OS.Version, req.OS.Build, req.OS.Edition, req.OS.Arch,
		req.Version, ms(now), ms(now), ip)
	if err != nil {
		return "", nil, err
	}
	if err := insertCert(ctx, tx, agentID, cert, now); err != nil {
		return "", nil, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE enrollment_tokens SET used_at = ?, agent_id = ? WHERE id = ? AND used_at IS NULL`,
		ms(now), agentID, tokenID)
	if err != nil {
		return "", nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", nil, ErrTokenInvalid
	}
	if err := audit(ctx, tx, now, Actor{User: "agent:" + agentID, IP: ip}, "agent.enroll", agentID,
		fmt.Sprintf("token:%d hostname=%s", tokenID, req.Hostname)); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, err
	}
	return agentID, cert, nil
}

func insertCert(ctx context.Context, tx *sql.Tx, agentID string, cert *x509.Certificate, now time.Time) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO certificates(serial, agent_id, not_before, not_after, issued_at) VALUES(?,?,?,?,?)`,
		cert.SerialNumber.Text(16), agentID, ms(cert.NotBefore), ms(cert.NotAfter), ms(now))
	return err
}

// AddCertificate speichert ein erneuertes Zertifikat. Das bisherige bleibt
// gültig, bis der Agent das neue zum ersten Mal nutzt.
func (s *Store) AddCertificate(ctx context.Context, agentID string, cert *x509.Certificate, ip string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM agents WHERE id = ?`, agentID).Scan(&status); err != nil {
		return err
	}
	if status != StatusActive {
		return ErrAgentInactive
	}
	if err := insertCert(ctx, tx, agentID, cert, now); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, Actor{User: "agent:" + agentID, IP: ip}, "agent.renew", agentID, "serial="+cert.SerialNumber.Text(16)); err != nil {
		return err
	}
	return tx.Commit()
}

// Authenticate prüft bei jeder Anfrage, ob das Zertifikat bekannt, nicht
// gesperrt und einem aktiven Agent zugeordnet ist. Wird ein Zertifikat zum
// ersten Mal genutzt, sperrt sie ältere Zertifikate desselben Agents.
func (s *Store) Authenticate(ctx context.Context, serial, agentID string, now time.Time) error {
	var (
		owner, status string
		revoked       sql.NullInt64
		firstUsed     sql.NullInt64
		notAfter      int64
	)
	err := s.r.QueryRowContext(ctx, `SELECT c.agent_id, a.status, c.revoked_at, c.first_used, c.not_after
		FROM certificates c JOIN agents a ON a.id = c.agent_id WHERE c.serial = ?`, serial).
		Scan(&owner, &status, &revoked, &firstUsed, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnknownCert
	}
	if err != nil {
		return err
	}
	if owner != agentID {
		return ErrUnknownCert
	}
	if revoked.Valid || status != StatusActive {
		return ErrRevoked
	}
	if notAfter <= ms(now) {
		return ErrRevoked
	}
	if firstUsed.Valid {
		return nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET first_used = ? WHERE serial = ? AND first_used IS NULL`, ms(now), serial); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET revoked_at = ?, revoke_reason = 'superseded'
		WHERE agent_id = ? AND serial <> ? AND revoked_at IS NULL AND issued_at <=
		(SELECT issued_at FROM certificates WHERE serial = ?)`, ms(now), agentID, serial, serial); err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeAgent sperrt den Agent und alle seine Zertifikate sofort und bricht
// offene Aufträge ab.
func (s *Store) RevokeAgent(ctx context.Context, a Actor, agentID, reason string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE agents SET status = ?, revoked_at = ? WHERE id = ? AND status = ?`,
		StatusRevoked, ms(now), agentID, StatusActive)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		var exists int
		if tx.QueryRowContext(ctx, `SELECT 1 FROM agents WHERE id = ?`, agentID).Scan(&exists) != nil {
			return ErrNotFound
		}
		return nil // schon gesperrt
	}
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET revoked_at = ?, revoke_reason = 'agent_revoked'
		WHERE agent_id = ? AND revoked_at IS NULL`, ms(now), agentID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'cancelled' WHERE agent_id = ? AND status IN ('pending','delivered','accepted')`, agentID); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "agent.revoke", agentID, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// DeletedAgent beschreibt, was DeleteAgent entfernt hat.
type DeletedAgent struct {
	Hostname string
	Jobs     int64
	Runs     int64
}

// DeleteAgent löscht einen gesperrten PC samt Zertifikaten, Aufträgen,
// Läufen, Inventar, Software-Hinweisen und PC-eigenen Einstellungen und
// Ausnahmen. Nur nach dem Sperren: Ein aktiver PC wird abgelehnt
// (ErrNotRevoked). Ein Zertifikat, das nicht mehr in der Datenbank steht,
// lehnt der Agent-Port ab (ErrUnknownCert), der PC kommt also auch so nicht
// wieder herein. Das Audit-Log bleibt; die Sicherungen im Repository der
// Datensicherung berührt das nicht (I19).
func (s *Store) DeleteAgent(ctx context.Context, a Actor, agentID string, now time.Time) (DeletedAgent, error) {
	var d DeletedAgent
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	var status string
	err = tx.QueryRowContext(ctx, `SELECT hostname, status FROM agents WHERE id = ?`, agentID).Scan(&d.Hostname, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	if err != nil {
		return d, err
	}
	if status != StatusRevoked {
		return d, ErrNotRevoked
	}
	count := func(q string) (int64, error) {
		var n int64
		err := tx.QueryRowContext(ctx, q, agentID).Scan(&n)
		return n, err
	}
	if d.Jobs, err = count(`SELECT COUNT(*) FROM jobs WHERE agent_id = ?`); err != nil {
		return d, err
	}
	if d.Runs, err = count(`SELECT COUNT(*) FROM runs WHERE agent_id = ?`); err != nil {
		return d, err
	}
	for _, q := range []string{
		`DELETE FROM runs WHERE agent_id = ?`,        // run_items per ON DELETE CASCADE
		`DELETE FROM backup_runs WHERE agent_id = ?`, // Stände im Repository bleiben (I19)
		`DELETE FROM backup_active WHERE agent_id = ?`,
		`DELETE FROM backup_markers WHERE agent_id = ?`,
		`DELETE FROM restore_sources WHERE agent_id = ?`,
		`DELETE FROM jobs WHERE agent_id = ?`,
		`DELETE FROM inventory WHERE agent_id = ?`,
		`DELETE FROM package_alerts WHERE agent_id = ?`,
		`DELETE FROM certificates WHERE agent_id = ?`,
		`DELETE FROM settings WHERE scope = 'pc' AND scope_id = ?`,
		`DELETE FROM exclusions WHERE scope = 'pc' AND scope_id = ?`,
		`UPDATE enrollment_tokens SET agent_id = NULL WHERE agent_id = ?`,
		`DELETE FROM agents WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, agentID); err != nil {
			return d, err
		}
	}
	detail := fmt.Sprintf("%s gelöscht, %d Aufträge, %d Läufe", d.Hostname, d.Jobs, d.Runs)
	if err := audit(ctx, tx, now, a, "agent.delete", agentID, detail); err != nil {
		return d, err
	}
	return d, tx.Commit()
}

// Heartbeat speichert den gemeldeten Zustand.
func (s *Store) Heartbeat(ctx context.Context, agentID string, h protocol.Heartbeat, ip string, now time.Time) error {
	// Ohne Defender-Stand (Agent vor E20) bleibt der gespeicherte.
	defender := ""
	if h.Defender != nil {
		b, err := json.Marshal(h.Defender)
		if err != nil {
			return err
		}
		defender = string(b)
	}
	_, err := s.w.ExecContext(ctx, `UPDATE agents SET hostname = ?, os_family = ?, os_version = ?, os_build = ?, os_edition = ?,
		os_arch = ?, agent_version = ?, runtime_version = ?, reboot_pending = ?, busy = ?, last_seen = ?, last_ip = ?,
		logged_on_users = ?, deferrals = ?, next_window = ?, policy_version = ?,
		defender = CASE WHEN ? = '' THEN defender ELSE ? END
		WHERE id = ? AND status = ?`,
		h.Hostname, h.OS.Family, h.OS.Version, h.OS.Build, h.OS.Edition, h.OS.Arch, h.Version, h.RuntimeVersion,
		h.RebootPending, h.Busy, ms(now), ip, h.LoggedOnUsers, h.Deferrals, nullMS(h.NextWindow), h.PolicyVersion,
		defender, defender, agentID, StatusActive)
	return err
}

// Touch aktualisiert nur den letzten Kontakt.
func (s *Store) Touch(ctx context.Context, agentID, ip string, now time.Time) error {
	_, err := s.w.ExecContext(ctx, `UPDATE agents SET last_seen = ?, last_ip = ? WHERE id = ? AND status = ?`,
		ms(now), ip, agentID, StatusActive)
	return err
}

const agentCols = `id, hostname, status, os_family, os_version, os_build, os_edition, os_arch, agent_version,
	runtime_version, reboot_pending, busy, enrolled_at, last_seen, last_ip, revoked_at, group_id,
	logged_on_users, deferrals, next_window, policy_version, defender, inventory_at, update_status, restore_until, auto_update`

func scanAgent(sc interface{ Scan(...any) error }) (Agent, error) {
	var a Agent
	var enrolled, seen, revoked, group, next, inventory, restoreUntil sql.NullInt64
	var defender, updates, autoUpdate string
	err := sc.Scan(&a.ID, &a.Hostname, &a.Status, &a.OS.Family, &a.OS.Version, &a.OS.Build, &a.OS.Edition, &a.OS.Arch,
		&a.AgentVersion, &a.RuntimeVersion, &a.RebootPending, &a.Busy, &enrolled, &seen, &a.LastIP, &revoked, &group,
		&a.LoggedOnUsers, &a.Deferrals, &next, &a.PolicyVersion, &defender, &inventory, &updates, &restoreUntil, &autoUpdate)
	a.EnrolledAt, a.LastSeen, a.RevokedAt, a.NextWindow = fromMS(enrolled), fromMS(seen), fromMS(revoked), fromMS(next)
	a.GroupID, a.InventoryAt, a.Updates = group.Int64, fromMS(inventory), parseUpdateStatus(updates)
	a.RestoreUntil, a.AutoUpdate = fromMS(restoreUntil), parseAutoUpdate(autoUpdate)
	if defender != "" {
		var d protocol.DefenderStatus
		if json.Unmarshal([]byte(defender), &d) == nil {
			a.Defender = &d
		}
	}
	return a, err
}

// GetAgent liefert einen Agent.
func (s *Store) GetAgent(ctx context.Context, id string) (Agent, error) {
	a, err := scanAgent(s.r.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// ListAgents liefert alle Agents nach Hostname.
func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY hostname, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
