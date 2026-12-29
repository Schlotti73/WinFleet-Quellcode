package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RedeliverAfter ist die Zeit, nach der ein zugestellter, aber nicht
// bestätigter Befehl erneut zugestellt wird. Der Agent führt jede ID nur
// einmal aus, daher schadet die Wiederholung nicht.
const RedeliverAfter = 2 * time.Minute

// Job ist ein Auftrag an einen Agent.
type Job struct {
	Command     protocol.Command
	AgentID     string
	Status      string
	CreatedBy   string
	DeliveredAt time.Time
	Deliveries  int
	AckedAt     time.Time
	Error       string
	Detail      string
	StartedAt   time.Time
	FinishedAt  time.Time
	Result      string
}

// EnqueueJob legt einen Auftrag an. Der Befehl wird vorher mit demselben Code
// validiert, den auch der Agent nutzt.
func (s *Store) EnqueueJob(ctx context.Context, a Actor, agentID string, c protocol.Command, now time.Time) error {
	if _, err := c.Validate(now); err != nil {
		return err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status string
	err = tx.QueryRowContext(ctx, `SELECT status FROM agents WHERE id = ?`, agentID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != StatusActive {
		return ErrAgentInactive
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id, agent_id, name, params, issued_at, expires_at, status, created_by, package_id)
		VALUES(?,?,?,?,?,?,'pending',?,?)`,
		c.ID, agentID, string(c.Name), string(c.Params), ms(c.IssuedAt), ms(c.ExpiresAt), a.User, packageOf(c))
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "job.create", agentID, fmt.Sprintf("%s %s %s", c.ID, c.Name, c.Params)); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertJobUncheckedForTest umgeht die Validierung und das Audit-Log. Nur für
// Tests, die einen manipulierten Server nachstellen und prüfen, dass der Agent
// ungültige Befehle selbst ablehnt. Kein Produktionscode ruft das auf.
func (s *Store) InsertJobUncheckedForTest(ctx context.Context, agentID string, c protocol.Command) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO jobs(id, agent_id, name, params, issued_at, expires_at, status, created_by)
		VALUES(?,?,?,?,?,?,'pending','test')`,
		c.ID, agentID, string(c.Name), string(c.Params), ms(c.IssuedAt), ms(c.ExpiresAt))
	return err
}

// NextCommands liefert offene Befehle für den Agent und markiert sie als
// zugestellt. Abgelaufene Aufträge werden dabei auf 'expired' gesetzt.
func (s *Store) NextCommands(ctx context.Context, agentID string, max int, now time.Time) ([]protocol.Command, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'expired'
		WHERE agent_id = ? AND status IN ('pending','delivered') AND expires_at <= ?`, agentID, ms(now)); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, name, params, issued_at, expires_at FROM jobs
		WHERE agent_id = ? AND (status = 'pending' OR (status = 'delivered' AND delivered_at <= ?))
		ORDER BY issued_at, id LIMIT ?`, agentID, ms(now.Add(-RedeliverAfter)), max)
	if err != nil {
		return nil, err
	}
	var out []protocol.Command
	for rows.Next() {
		var c protocol.Command
		var name, params string
		var issued, expires sql.NullInt64
		if err := rows.Scan(&c.ID, &name, &params, &issued, &expires); err != nil {
			rows.Close()
			return nil, err
		}
		c.Name = protocol.Name(name)
		if params != "" {
			c.Params = json.RawMessage(params)
		}
		c.IssuedAt, c.ExpiresAt = fromMS(issued), fromMS(expires)
		out = append(out, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'delivered', delivered_at = ?, deliveries = deliveries + 1
			WHERE id = ?`, ms(now), c.ID); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// HasPending meldet, ob für den Agent etwas zuzustellen ist.
func (s *Store) HasPending(ctx context.Context, agentID string, now time.Time) (bool, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE agent_id = ? AND expires_at > ?
		AND (status = 'pending' OR (status = 'delivered' AND delivered_at <= ?))`,
		agentID, ms(now), ms(now.Add(-RedeliverAfter))).Scan(&n)
	return n > 0, err
}

// Ack speichert die Rückmeldung des Agents. Ein Agent kann nur eigene Aufträge
// bestätigen. Abgeschlossene Aufträge ändern sich nicht mehr.
func (s *Store) Ack(ctx context.Context, agentID string, a protocol.Ack, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET status = ?, acked_at = ?, error = ?, detail = ?
		WHERE id = ? AND agent_id = ? AND status IN ('pending','delivered','accepted')`,
		string(a.Status), ms(now), a.Error, a.Detail, a.CommandID, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		var exists int
		if tx.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id = ? AND agent_id = ?`, a.CommandID, agentID).Scan(&exists) != nil {
			return ErrNotFound
		}
		return nil // schon abgeschlossen, Wiederholung
	}
	if a.Status == protocol.AckRejected {
		// Ein vom Agent abgelehnter Befehl heißt: Server und Agent sind sich
		// über die Befehlsliste uneinig oder der Server ist manipuliert.
		if err := audit(ctx, tx, now, Actor{User: "agent:" + agentID}, "job.rejected_by_agent", agentID,
			fmt.Sprintf("%s %s: %s", a.CommandID, a.Error, a.Detail)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveResult speichert das Ergebnis eines Auftrags. Ein Ergebnis darf mehrfach
// ankommen (Nachliefern aus dem Spool); gespeichert wird nur das erste.
func (s *Store) SaveResult(ctx context.Context, agentID string, r protocol.Result) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveResultTx(ctx, tx, agentID, r); err != nil {
		return err
	}
	return tx.Commit()
}

// ScheduleActor steht als Auftraggeber an Läufen, die der Agent nach seinem
// Zeitplan selbst gestartet hat.
const ScheduleActor = "zeitplan"

// SaveScheduledResult speichert das Ergebnis eines geplanten Laufs. Dafür
// gibt es noch keinen Auftrag; er wird mit dem Ergebnis angelegt. Kommt das
// Ergebnis doppelt (Spool), bleibt es beim ersten. Gehört die ID schon einem
// anderen Agent, kommt ErrNotFound.
func (s *Store) SaveScheduledResult(ctx context.Context, agentID string, r protocol.Result) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner string
	err = tx.QueryRowContext(ctx, `SELECT agent_id FROM jobs WHERE id = ?`, r.CommandID).Scan(&owner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var data protocol.RunData
		_ = json.Unmarshal(r.Data, &data)
		var parts []protocol.Part
		for _, p := range []struct {
			part protocol.Part
			r    *protocol.PartResult
		}{{protocol.PartWinget, data.Winget}, {protocol.PartWU, data.WU}, {protocol.PartReboot, data.Reboot}} {
			if p.r != nil {
				parts = append(parts, p.part)
			}
		}
		params, _ := json.Marshal(protocol.RunNowParams{Parts: parts})
		issued := r.StartedAt
		if issued.IsZero() {
			issued = r.FinishedAt
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO jobs(id, agent_id, name, params, issued_at, expires_at, status, created_by)
			VALUES(?,?,?,?,?,?,'accepted',?)`, r.CommandID, agentID, string(protocol.CmdRunNow), string(params), ms(issued), ms(r.FinishedAt), ScheduleActor); err != nil {
			return err
		}
		if err := audit(ctx, tx, r.FinishedAt, Actor{User: "agent:" + agentID}, "run.scheduled", agentID, r.CommandID+" "+string(params)); err != nil {
			return err
		}
	case err != nil:
		return err
	case owner != agentID:
		return ErrNotFound
	}
	if err := saveResultTx(ctx, tx, agentID, r); err != nil {
		return err
	}
	return tx.Commit()
}

func saveResultTx(ctx context.Context, tx *sql.Tx, agentID string, r protocol.Result) error {
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET status = ?, error = ?, detail = ?, started_at = ?, finished_at = ?,
		result = ?, acked_at = COALESCE(acked_at, ?)
		WHERE id = ? AND agent_id = ? AND status IN ('pending','delivered','accepted')`,
		string(r.Status), r.Error, r.Detail, nullMS(r.StartedAt), nullMS(r.FinishedAt), string(r.Data),
		ms(r.FinishedAt), r.CommandID, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		var exists int
		if tx.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id = ? AND agent_id = ?`, r.CommandID, agentID).Scan(&exists) != nil {
			return ErrNotFound
		}
		return nil
	}
	// Fehlt danach ein Programm, steht das unter „Braucht Aufmerksamkeit“.
	if err := recordAlerts(ctx, tx, agentID, r); err != nil {
		return err
	}
	// Abgeschlossene Läufe bekommen einen Eintrag für Berichte.
	return insertRun(ctx, tx, r.CommandID)
}

// GetJob liefert einen Auftrag.
func (s *Store) GetJob(ctx context.Context, id string) (Job, error) {
	var j Job
	var name, params string
	var issued, expires, delivered, acked, started, finished sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT id, agent_id, name, params, issued_at, expires_at, status, created_by,
		delivered_at, deliveries, acked_at, error, detail, started_at, finished_at, result FROM jobs WHERE id = ?`, id).
		Scan(&j.Command.ID, &j.AgentID, &name, &params, &issued, &expires, &j.Status, &j.CreatedBy,
			&delivered, &j.Deliveries, &acked, &j.Error, &j.Detail, &started, &finished, &j.Result)
	j.StartedAt, j.FinishedAt = fromMS(started), fromMS(finished)
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	j.Command.Name = protocol.Name(name)
	if params != "" {
		j.Command.Params = json.RawMessage(params)
	}
	j.Command.IssuedAt, j.Command.ExpiresAt = fromMS(issued), fromMS(expires)
	j.DeliveredAt, j.AckedAt = fromMS(delivered), fromMS(acked)
	return j, err
}
