package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// RunRetention: So lange bleiben Läufe und erledigte Aufträge erhalten
// (E18). Das Audit-Log ist ausgenommen.
const RunRetention = 90 * 24 * time.Hour

// Auslöser eines Laufs.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule" // M5
)

// PartSummary ist der Zustand eines Teils ohne Pakete.
type PartSummary struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Run ist ein abgeschlossener Lauf.
type Run struct {
	ID             string
	AgentID        string
	Hostname       string
	Group          string
	AgentVersion   string
	RuntimeVersion string
	OSVersion      string
	OSBuild        int
	Trigger        string
	CreatedBy      string
	IssuedAt       time.Time
	StartedAt      time.Time
	FinishedAt     time.Time
	Status         string
	Error          string
	Detail         string
	Parts          map[string]PartSummary
	Schedule       *protocol.ScheduleInfo
	Chosen         bool // einzeln ausgewählte Windows-Updates (E48)
	Timeline       []protocol.Progress
	// Zähler je Ergebnis, nur in ListRuns gefüllt.
	Counts map[string]int
}

// RunItem ist ein Paket eines Laufs.
type RunItem struct {
	Part string
	protocol.PackageResult
}

// Felder vom PC werden gekürzt, bevor sie in die Datenbank gehen.
func clean(s string, n int) string { return protocol.CleanField(clipString(s, n)) }

func clipString(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// insertRun legt den Lauf zum Auftrag an, falls er ein abgeschlossener
// run.now ist und noch keinen Lauf hat. Läuft in der Transaktion des
// Aufrufers.
func insertRun(ctx context.Context, tx *sql.Tx, jobID string) error {
	var agentID, name, createdBy, status, errCode, detail, result, params string
	var issued int64
	var started, finished sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT agent_id, name, created_by, status, error, detail, result, issued_at, started_at, finished_at, params
		FROM jobs WHERE id = ?`, jobID).Scan(&agentID, &name, &createdBy, &status, &errCode, &detail, &result, &issued, &started, &finished, &params)
	if err != nil {
		return err
	}
	if name != string(protocol.CmdRunNow) || (status != "done" && status != "failed") {
		return nil
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM runs WHERE id = ?`, jobID).Scan(&exists); err != nil || exists > 0 {
		return err
	}
	var host, version, runtime, osVersion, group string
	var build int
	if err := tx.QueryRowContext(ctx, `SELECT a.hostname, a.agent_version, a.runtime_version, a.os_version, a.os_build, coalesce(g.name, '')
		FROM agents a LEFT JOIN groups g ON g.id = a.group_id WHERE a.id = ?`, agentID).
		Scan(&host, &version, &runtime, &osVersion, &build, &group); err != nil {
		return err
	}
	fin := finished.Int64
	if !finished.Valid {
		fin = issued
	}
	var data protocol.RunData
	_ = json.Unmarshal([]byte(result), &data) // ohne lesbare Daten bleibt der Lauf ohne Pakete
	parts := map[string]PartSummary{}
	var items []RunItem
	for _, p := range []struct {
		name string
		r    *protocol.PartResult
	}{{"winget", data.Winget}, {"wu", data.WU}, {"reboot", data.Reboot}} {
		if p.r == nil {
			continue
		}
		parts[p.name] = PartSummary{Status: clean(p.r.Status, 20), Error: clean(p.r.Error, 64), Detail: clean(p.r.Detail, 500)}
		for i, pkg := range p.r.Packages {
			if i >= protocol.MaxInventoryPackages {
				break
			}
			items = append(items, RunItem{Part: p.name, PackageResult: pkg})
		}
	}
	partsJSON, _ := json.Marshal(parts)
	var cmd protocol.RunNowParams
	_ = json.Unmarshal([]byte(params), &cmd)
	scheduleJSON := ""
	if data.Schedule != nil {
		b, _ := json.Marshal(data.Schedule)
		scheduleJSON = string(b)
	}
	trigger := TriggerManual
	if createdBy == ScheduleActor {
		trigger = TriggerSchedule
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO runs(id, agent_id, hostname, group_name, agent_version, runtime_version, os_version, os_build,
		run_trigger, created_by, issued_at, started_at, finished_at, status, error, detail, parts, schedule, chosen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		jobID, agentID, host, group, version, runtime, osVersion, build, trigger, createdBy, issued, started, fin,
		status, errCode, clipString(detail, 2000), string(partsJSON), scheduleJSON, len(cmd.Updates) > 0); err != nil {
		return err
	}
	for i, it := range items {
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_items(run_id, seq, part, package_id, name, outcome, from_version, to_version,
			attempts, status, installer_code, hresult, reboot_required, error, detail, reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			jobID, i, it.Part, clean(it.ID, 256), clean(it.Name, 256), clean(it.Outcome, 32), clean(it.FromVersion, 128), clean(it.ToVersion, 128),
			min(max(it.Attempts, 0), 100), clean(it.Status, 64), int64(it.InstallerErrorCode), int64(it.HResult), it.RebootRequired,
			clean(it.Error, 64), clean(it.Detail, 500), clean(it.Reason, 300)); err != nil {
			return err
		}
	}
	return nil
}

// BackfillRuns legt Läufe für ältere Ergebnisse an, die vor Migration 007
// gespeichert wurden. Liefert die Zahl der angelegten Läufe.
func (s *Store) BackfillRuns(ctx context.Context) (int, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT j.id FROM jobs j LEFT JOIN runs r ON r.id = j.id
		WHERE j.name = 'run.now' AND j.status IN ('done', 'failed') AND r.id IS NULL`)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		tx, err := s.w.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		if err := insertRun(ctx, tx, id); err != nil {
			tx.Rollback()
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// SetRunTimeline speichert die Fortschrittsmeldungen am Lauf. Der Aufrufer
// gibt immer alle bekannten Meldungen; später eintreffende ersetzen so den
// früheren Stand. Ohne Meldungen oder ohne Lauf passiert nichts.
func (s *Store) SetRunTimeline(ctx context.Context, runID string, events []protocol.Progress) error {
	if len(events) == 0 {
		return nil
	}
	b, err := json.Marshal(events)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `UPDATE runs SET timeline = ? WHERE id = ?`, string(b), runID)
	return err
}

const runCols = `r.id, r.agent_id, r.hostname, r.group_name, r.agent_version, r.runtime_version, r.os_version, r.os_build, r.run_trigger,
	r.created_by, r.issued_at, r.started_at, r.finished_at, r.status, r.error, r.detail, r.parts, r.schedule, r.chosen`

func scanRun(sc interface{ Scan(...any) error }, extra ...any) (Run, error) {
	var r Run
	var issued, finished int64
	var started sql.NullInt64
	var parts, sched string
	dest := append([]any{&r.ID, &r.AgentID, &r.Hostname, &r.Group, &r.AgentVersion, &r.RuntimeVersion, &r.OSVersion, &r.OSBuild,
		&r.Trigger, &r.CreatedBy, &issued, &started, &finished, &r.Status, &r.Error, &r.Detail, &parts, &sched, &r.Chosen}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return r, err
	}
	r.IssuedAt, r.StartedAt, r.FinishedAt = time.UnixMilli(issued).UTC(), fromMS(started), time.UnixMilli(finished).UTC()
	r.Parts = map[string]PartSummary{}
	_ = json.Unmarshal([]byte(parts), &r.Parts)
	if sched != "" {
		var si protocol.ScheduleInfo
		if json.Unmarshal([]byte(sched), &si) == nil {
			r.Schedule = &si
		}
	}
	return r, nil
}

// ListRuns liefert die neuesten Läufe, optional nur eines Agents.
func (s *Store) ListRuns(ctx context.Context, agentID string, limit int) ([]Run, error) {
	q := `SELECT ` + runCols + ` FROM runs r`
	args := []any{}
	if agentID != "" {
		q += ` WHERE r.agent_id = ?`
		args = append(args, agentID)
	}
	q += ` ORDER BY r.finished_at DESC, r.id LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var out []Run
	index := map[string]int{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		r.Counts = map[string]int{}
		index[r.ID] = len(out)
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	// Zähler je Ergebnis für die angezeigten Läufe.
	crows, err := s.r.QueryContext(ctx, `SELECT run_id, outcome, count(*) FROM run_items WHERE run_id IN
		(SELECT r.id FROM runs r `+map[bool]string{true: `WHERE r.agent_id = ? `, false: ``}[agentID != ""]+
		`ORDER BY r.finished_at DESC, r.id LIMIT ?) GROUP BY run_id, outcome`, args...)
	if err != nil {
		return nil, err
	}
	defer crows.Close()
	for crows.Next() {
		var id, outcome string
		var n int
		if err := crows.Scan(&id, &outcome, &n); err != nil {
			return nil, err
		}
		if i, ok := index[id]; ok {
			out[i].Counts[outcome] = n
		}
	}
	return out, crows.Err()
}

// GetRun liefert einen Lauf mit seinen Paketen.
func (s *Store) GetRun(ctx context.Context, id string) (Run, []RunItem, error) {
	var timeline string
	r, err := scanRun(s.r.QueryRowContext(ctx, `SELECT `+runCols+`, r.timeline FROM runs r WHERE r.id = ?`, id), &timeline)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil, ErrNotFound
	}
	if err != nil {
		return r, nil, err
	}
	if timeline != "" {
		_ = json.Unmarshal([]byte(timeline), &r.Timeline)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT part, package_id, name, outcome, from_version, to_version, attempts, status, installer_code,
		hresult, reboot_required, error, detail, reason FROM run_items WHERE run_id = ? ORDER BY seq`, id)
	if err != nil {
		return r, nil, err
	}
	defer rows.Close()
	var items []RunItem
	for rows.Next() {
		var it RunItem
		var code, hres int64
		if err := rows.Scan(&it.Part, &it.ID, &it.Name, &it.Outcome, &it.FromVersion, &it.ToVersion, &it.Attempts, &it.Status, &code,
			&hres, &it.RebootRequired, &it.Error, &it.Detail, &it.Reason); err != nil {
			return r, nil, err
		}
		it.InstallerErrorCode, it.HResult = uint32(code), int32(hres)
		items = append(items, it)
	}
	return r, items, rows.Err()
}

// PurgeRuns löscht Läufe und abgeschlossene Aufträge, die älter als
// RunRetention sind. Liefert die Zahl der gelöschten Läufe und Aufträge.
func (s *Store) PurgeRuns(ctx context.Context, now time.Time) (int, int, error) {
	cut := ms(now.Add(-RunRetention))
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE finished_at < ?`, cut)
	if err != nil {
		return 0, 0, err
	}
	runs, _ := res.RowsAffected()
	res, err = tx.ExecContext(ctx, `DELETE FROM jobs WHERE status IN ('done', 'failed', 'rejected', 'expired', 'cancelled')
		AND coalesce(finished_at, acked_at, expires_at) < ? AND id NOT IN (SELECT id FROM runs)`, cut)
	if err != nil {
		return 0, 0, err
	}
	jobs, _ := res.RowsAffected()
	return int(runs), int(jobs), tx.Commit()
}
