package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// AgentRelease ist ein importiertes Agent-Release.
type AgentRelease struct {
	release.Agent
	ImportedAt time.Time
	ImportedBy string
	Verified   bool
	ApprovedAt time.Time
	ApprovedBy string
}

// RuntimeRelease ist ein importiertes Laufzeitpaket.
type RuntimeRelease struct {
	release.Runtime
	ImportedAt time.Time
	ImportedBy string
}

// ErrReleaseConflict: Die Version gibt es schon mit anderem Inhalt.
var ErrReleaseConflict = errors.New("diese Version gibt es schon mit anderem Inhalt; ein Release wird nie überschrieben")

// AddRuntimeRelease trägt ein Laufzeitpaket ein. Gibt es die Version schon
// mit gleichem Inhalt, passiert nichts (false).
func (s *Store) AddRuntimeRelease(ctx context.Context, a Actor, r release.Runtime, now time.Time) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var sum string
	err = tx.QueryRowContext(ctx, `SELECT sha256 FROM runtime_releases WHERE version = ?`, r.Version).Scan(&sum)
	switch {
	case err == nil && sum == r.SHA256:
		return false, nil
	case err == nil:
		return false, ErrReleaseConflict
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO runtime_releases(version, sha256, manifest_sha256, size, pwsh_version, module_version,
		created_at, imported_at, imported_by) VALUES(?,?,?,?,?,?,?,?,?)`,
		r.Version, r.SHA256, r.ManifestSHA256, r.Size, r.PwshVersion, r.ModuleVersion, ms(r.Created), ms(now), a.User)
	if err != nil {
		return false, err
	}
	if err := audit(ctx, tx, now, a, "release.import", "runtime "+r.Version, fmt.Sprintf("sha256 %s", r.SHA256)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// AddAgentRelease trägt ein Agent-Release ein. verified ist falsch, wenn es
// ohne Signaturprüfung importiert wurde (nur VM-Proben).
func (s *Store) AddAgentRelease(ctx context.Context, a Actor, r release.Agent, verified bool, now time.Time) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var sum string
	err = tx.QueryRowContext(ctx, `SELECT sha256 FROM agent_releases WHERE version = ?`, r.Version).Scan(&sum)
	switch {
	case err == nil && sum == r.SHA256:
		return false, nil
	case err == nil:
		return false, ErrReleaseConflict
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_releases(version, min_version, sha256, size, runtime_version, runtime_sha256, notes,
		created_at, imported_at, imported_by, verified) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.Version, r.MinVersion, r.SHA256, r.Size, r.Runtime.Version, r.Runtime.ZipSHA256, r.Notes, ms(r.Created), ms(now), a.User, verified)
	if err != nil {
		return false, err
	}
	detail := fmt.Sprintf("ab %s, Laufzeitpaket %s, sha256 %s", r.MinVersion, r.Runtime.Version, r.SHA256)
	if !verified {
		detail += ", OHNE Signaturprüfung"
	}
	if err := audit(ctx, tx, now, a, "release.import", "agent "+r.Version, detail); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// AgentReleases liefert alle Agent-Releases, neueste Version zuerst.
func (s *Store) AgentReleases(ctx context.Context) ([]AgentRelease, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT version, min_version, sha256, size, runtime_version, runtime_sha256, notes, created_at,
		imported_at, imported_by, verified, approved_at, approved_by FROM agent_releases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRelease
	for rows.Next() {
		var r AgentRelease
		var created, imported, approved sql.NullInt64
		if err := rows.Scan(&r.Version, &r.MinVersion, &r.SHA256, &r.Size, &r.Runtime.Version, &r.Runtime.ZipSHA256, &r.Notes,
			&created, &imported, &r.ImportedBy, &r.Verified, &approved, &r.ApprovedBy); err != nil {
			return nil, err
		}
		r.Kind, r.File = release.KindAgent, release.AgentFile
		r.Created, r.ImportedAt, r.ApprovedAt = fromMS(created), fromMS(imported), fromMS(approved)
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b AgentRelease) int { return release.Compare(b.Version, a.Version) })
	return out, rows.Err()
}

// RuntimeReleases liefert alle Laufzeitpakete, neueste zuerst.
func (s *Store) RuntimeReleases(ctx context.Context) ([]RuntimeRelease, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT version, sha256, manifest_sha256, size, pwsh_version, module_version, created_at,
		imported_at, imported_by FROM runtime_releases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuntimeRelease
	for rows.Next() {
		var r RuntimeRelease
		var created, imported sql.NullInt64
		if err := rows.Scan(&r.Version, &r.SHA256, &r.ManifestSHA256, &r.Size, &r.PwshVersion, &r.ModuleVersion, &created, &imported, &r.ImportedBy); err != nil {
			return nil, err
		}
		r.Kind, r.File = release.KindRuntime, release.RuntimeFile(r.Version)
		r.Created, r.ImportedAt = fromMS(created), fromMS(imported)
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b RuntimeRelease) int { return release.Compare(b.Version, a.Version) })
	return out, rows.Err()
}

// GetAgentRelease liefert ein Release oder ErrNotFound.
func (s *Store) GetAgentRelease(ctx context.Context, version string) (AgentRelease, error) {
	list, err := s.AgentReleases(ctx)
	if err != nil {
		return AgentRelease{}, err
	}
	for _, r := range list {
		if r.Version == version {
			return r, nil
		}
	}
	return AgentRelease{}, ErrNotFound
}

// SetReleaseApproval gibt ein Release frei oder zieht die Freigabe zurück.
// Die höchste freigegebene Version ist der Maßstab für „Agent veraltet“.
func (s *Store) SetReleaseApproval(ctx context.Context, a Actor, version string, approved bool, now time.Time) error {
	if !protocol.ValidVersion(version) {
		return ErrNotFound
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var res sql.Result
	action := "release.approve"
	if approved {
		res, err = tx.ExecContext(ctx, `UPDATE agent_releases SET approved_at = ?, approved_by = ? WHERE version = ?`, ms(now), a.User, version)
	} else {
		action = "release.withdraw"
		res, err = tx.ExecContext(ctx, `UPDATE agent_releases SET approved_at = NULL, approved_by = '' WHERE version = ?`, version)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := audit(ctx, tx, now, a, action, "agent "+version, ""); err != nil {
		return err
	}
	return tx.Commit()
}

// ApprovedVersion ist die höchste freigegebene Agent-Version oder "".
func (s *Store) ApprovedVersion(ctx context.Context) (string, error) {
	list, err := s.AgentReleases(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range list {
		if !r.ApprovedAt.IsZero() {
			return r.Version, nil
		}
	}
	return "", nil
}

// JobsByName liefert die letzten Aufträge eines Befehls über alle PCs.
func (s *Store) JobsByName(ctx context.Context, name protocol.Name, limit int) ([]Job, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM jobs WHERE name = ? ORDER BY issued_at DESC LIMIT ?`, string(name), limit)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Job, 0, len(ids))
	for _, id := range ids {
		j, err := s.GetJob(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

// OpenUpdateVersions nennt die Zielversionen der agent.update-Aufträge, die
// noch laufen können: nicht abgelaufene und angenommene ohne Ergebnis, diese
// höchstens 30 Tage lang.
func (s *Store) OpenUpdateVersions(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT params FROM jobs WHERE name = ? AND
		((status IN ('pending', 'delivered') AND expires_at > ?) OR (status = 'accepted' AND issued_at > ?))`,
		string(protocol.CmdAgentUpdate), ms(now), ms(now.AddDate(0, 0, -30)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var p protocol.AgentUpdateParams
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			return nil, fmt.Errorf("Auftrag agent.update: %w", err)
		}
		out = append(out, p.Version)
	}
	return out, rows.Err()
}

// DeleteReleases entfernt Agent-Releases und Laufzeitpakete aus der
// Datenbank, je Version mit einem Eintrag im Audit-Log. Ein Laufzeitpaket,
// das ein verbleibendes Release nennt, ist ein Fehler. Eine gelöschte
// Version lässt sich wieder importieren.
func (s *Store) DeleteReleases(ctx context.Context, a Actor, agents, runtimes []string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, v := range agents {
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_releases WHERE version = ?`, v); err != nil {
			return err
		}
		if err := audit(ctx, tx, now, a, "release.delete", "agent "+v, "alte Version samt Setup gelöscht"); err != nil {
			return err
		}
	}
	for _, v := range runtimes {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_releases WHERE runtime_version = ?`, v).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("Laufzeitpaket %s wird noch gebraucht", v)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM runtime_releases WHERE version = ?`, v); err != nil {
			return err
		}
		if err := audit(ctx, tx, now, a, "release.delete", "runtime "+v, "von keiner Agent-Version mehr genutzt"); err != nil {
			return err
		}
	}
	return tx.Commit()
}
