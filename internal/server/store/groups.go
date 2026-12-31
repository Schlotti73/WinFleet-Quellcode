package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrGroupTaken: Der Gruppenname ist schon vergeben (ohne Rücksicht auf
// Groß- und Kleinschreibung).
var ErrGroupTaken = errors.New("Gruppenname schon vergeben")

// Group ist eine Gruppe von PCs.
type Group struct {
	ID      int64
	Name    string
	Members int
	Created time.Time
}

// CleanGroupName prüft einen Gruppennamen.
func CleanGroupName(s string) (string, error) {
	n := strings.Join(strings.Fields(s), " ")
	if n == "" || utf8.RuneCountInString(n) > 60 {
		return "", errors.New("Gruppenname: 1 bis 60 Zeichen")
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("Gruppenname enthält Steuerzeichen")
		}
	}
	return n, nil
}

// ListGroups liefert alle Gruppen mit Mitgliederzahl, nach Name.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT g.id, g.name, g.created_at, count(a.id) FROM groups g
		LEFT JOIN agents a ON a.group_id = g.id GROUP BY g.id ORDER BY g.name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		var created int64
		if err := rows.Scan(&g.ID, &g.Name, &created, &g.Members); err != nil {
			return nil, err
		}
		g.Created = time.UnixMilli(created).UTC()
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateGroup legt eine Gruppe an.
func (s *Store) CreateGroup(ctx context.Context, a Actor, name string, now time.Time) (int64, error) {
	name, err := CleanGroupName(name)
	if err != nil {
		return 0, err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM groups WHERE name = ?`, name).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, ErrGroupTaken
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO groups(name, created_at, created_by) VALUES(?,?,?)`, name, ms(now), a.User)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if err := audit(ctx, tx, now, a, "group.create", fmt.Sprintf("group:%d", id), name); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// DeleteGroup löscht die Gruppe; ihre PCs sind danach ohne Gruppe. Liefert
// die Zahl der betroffenen PCs.
func (s *Store) DeleteGroup(ctx context.Context, a Actor, id int64, now time.Time) (int, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var name string
	var members int
	err = tx.QueryRowContext(ctx, `SELECT g.name, (SELECT count(*) FROM agents WHERE group_id = g.id) FROM groups g WHERE g.id = ?`, id).
		Scan(&name, &members)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id); err != nil {
		return 0, err
	}
	// Einstellungen und Ausnahmen der Gruppe fallen mit ihr weg.
	if err := deleteScope(ctx, tx, ScopeGroup, fmt.Sprint(id)); err != nil {
		return 0, err
	}
	if err := audit(ctx, tx, now, a, "group.delete", fmt.Sprintf("group:%d", id), fmt.Sprintf("%s, %d PCs ohne Gruppe", name, members)); err != nil {
		return 0, err
	}
	return members, tx.Commit()
}

// SetAgentGroup ordnet die PCs einer Gruppe zu (groupID 0: keine Gruppe).
// Liefert die Zahl der geänderten PCs.
func (s *Store) SetAgentGroup(ctx context.Context, a Actor, agentIDs []string, groupID int64, now time.Time) (int, error) {
	if len(agentIDs) == 0 {
		return 0, nil
	}
	if len(agentIDs) > 5000 {
		return 0, errors.New("zu viele PCs auf einmal")
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	target := "keine Gruppe"
	group := sql.NullInt64{}
	if groupID != 0 {
		if err := tx.QueryRowContext(ctx, `SELECT name FROM groups WHERE id = ?`, groupID).Scan(&target); errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		} else if err != nil {
			return 0, err
		}
		group = sql.NullInt64{Int64: groupID, Valid: true}
	}
	changed := 0
	for _, id := range agentIDs {
		res, err := tx.ExecContext(ctx, `UPDATE agents SET group_id = ? WHERE id = ? AND group_id IS NOT ?`, group, id, group)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		changed++
		if err := audit(ctx, tx, now, a, "agent.group", id, target); err != nil {
			return 0, err
		}
	}
	return changed, tx.Commit()
}

// AgentStats sind Kennzahlen je PC für die Übersicht.
type AgentStats struct {
	Updates      int // Updates aus winget, die WinFleet einspielen kann
	NotUpdatable int // MSIX-Pakete mit Update
	// UpdateIDs sind die Paket-IDs hinter Updates, damit das Webinterface
	// ausgenommene Pakete herausrechnen kann.
	UpdateIDs []string
	LastRun   Job // letzter run.now; leer, wenn es keinen gab
	// Alerts sind offene Hinweise auf Programme, die nach einem Auftrag
	// fehlen (M7).
	Alerts []PackageAlert
	// LastWUSuccess ist das Ende des letzten erfolgreichen Teils Windows
	// Update (run.now) oder wu.install (E19); null, wenn es keinen gab.
	LastWUSuccess time.Time
}

// Stats liefert die Kennzahlen aller PCs.
func (s *Store) Stats(ctx context.Context) (map[string]AgentStats, error) {
	out := map[string]AgentStats{}
	rows, err := s.r.QueryContext(ctx, `SELECT agent_id, package_id, installer_type
		FROM inventory WHERE update_available = 1 AND source = 'winget' ORDER BY agent_id, package_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, pkg, typ string
		if err := rows.Scan(&id, &pkg, &typ); err != nil {
			rows.Close()
			return nil, err
		}
		st := out[id]
		if typ == "msix" {
			st.NotUpdatable++
		} else {
			st.Updates++
			st.UpdateIDs = append(st.UpdateIDs, pkg)
		}
		out[id] = st
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.r.QueryContext(ctx, `SELECT j.id, j.agent_id, j.issued_at, j.status, j.created_by, j.error, j.detail, j.finished_at
		FROM jobs j WHERE j.name = 'run.now' AND j.issued_at = (SELECT max(issued_at) FROM jobs WHERE agent_id = j.agent_id AND name = 'run.now')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var j Job
		var issued, finished sql.NullInt64
		if err := rows.Scan(&j.Command.ID, &j.AgentID, &issued, &j.Status, &j.CreatedBy, &j.Error, &j.Detail, &finished); err != nil {
			return nil, err
		}
		j.Command.Name = "run.now"
		j.Command.IssuedAt, j.FinishedAt = fromMS(issued), fromMS(finished)
		st := out[j.AgentID]
		st.LastRun = j
		out[j.AgentID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.lastWUSuccess(ctx, out); err != nil {
		return nil, err
	}
	alerts, err := s.OpenAlerts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range alerts {
		st := out[a.AgentID]
		st.Alerts = append(st.Alerts, a)
		out[a.AgentID] = st
	}
	return out, nil
}

// lastWUSuccess trägt je PC das Ende des letzten erfolgreichen Durchgangs
// Windows Update ein: ein Lauf, dessen Teil wu done ist, oder ein
// wu.install mit done. Einzeln ausgewählte Updates (E48) zählen nicht. Läufe bleiben 90 Tage, das reicht für die 14 Tage
// aus E19.
func (s *Store) lastWUSuccess(ctx context.Context, out map[string]AgentStats) error {
	rows, err := s.r.QueryContext(ctx, `SELECT agent_id, max(t) FROM (
		SELECT agent_id, finished_at AS t FROM runs
			WHERE CASE WHEN json_valid(parts) THEN json_extract(parts, '$.wu.status') END = 'done' AND chosen = 0
		UNION ALL
		SELECT agent_id, finished_at FROM jobs
			WHERE name = 'wu.install' AND status = 'done' AND finished_at IS NOT NULL
	) GROUP BY agent_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var t sql.NullInt64
		if err := rows.Scan(&id, &t); err != nil {
			return err
		}
		st := out[id]
		st.LastWUSuccess = fromMS(t)
		out[id] = st
	}
	return rows.Err()
}

// EnrollmentToken ist ein Beitritts-Token, ohne den Klartext.
type EnrollmentToken struct {
	ID        int64
	Note      string
	CreatedAt time.Time
	CreatedBy string
	ExpiresAt time.Time
	UsedAt    time.Time
	AgentID   string
}

// ListEnrollmentTokens liefert die neuesten Tokens zuerst.
func (s *Store) ListEnrollmentTokens(ctx context.Context, limit int) ([]EnrollmentToken, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, note, created_at, created_by, expires_at, used_at, coalesce(agent_id, '')
		FROM enrollment_tokens ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentToken
	for rows.Next() {
		var t EnrollmentToken
		var created, expires, used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Note, &created, &t.CreatedBy, &expires, &used, &t.AgentID); err != nil {
			return nil, err
		}
		t.CreatedAt, t.ExpiresAt, t.UsedAt = fromMS(created), fromMS(expires), fromMS(used)
		out = append(out, t)
	}
	return out, rows.Err()
}

// WithdrawToken macht ein unbenutztes Token sofort ungültig.
func (s *Store) WithdrawToken(ctx context.Context, a Actor, id int64, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET expires_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
		ms(now), id, ms(now))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrTokenInvalid
	}
	if err := audit(ctx, tx, now, a, "token.withdraw", fmt.Sprintf("token:%d", id), ""); err != nil {
		return err
	}
	return tx.Commit()
}
