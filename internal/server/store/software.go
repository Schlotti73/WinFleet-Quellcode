package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Software-Aufträge (M7, E13, E17): Aufträge je Paket, Freigabe für
// Uninstall-Install und Hinweise auf fehlende Programme.

// SoftwareCommands sind die Befehle, die sich auf ein Paket beziehen.
var SoftwareCommands = []protocol.Name{protocol.CmdWingetInstall, protocol.CmdWingetUninstall,
	protocol.CmdWingetReinstall, protocol.CmdWingetUpgrade}

func isSoftware(n protocol.Name) bool {
	for _, c := range SoftwareCommands {
		if c == n {
			return true
		}
	}
	return false
}

// packageOf liefert die Paket-ID eines Software-Auftrags, sonst "".
func packageOf(c protocol.Command) string {
	if !isSoftware(c.Name) {
		return ""
	}
	var p protocol.PackageParams
	if json.Unmarshal(c.Params, &p) != nil || !protocol.ValidPackageID(p.ID) {
		return ""
	}
	return p.ID
}

// Arten von Hinweisen auf fehlende Programme.
const (
	AlertMissing     = "missing"     // nach Upgrade, Entfernen fremd oder Uninstall-Install nicht mehr installiert
	AlertInterrupted = "interrupted" // Uninstall-Install unterbrochen, Programm kann fehlen
)

// recordAlerts legt Hinweise für Pakete an, die nach dem Auftrag fehlen.
// Läuft in der Transaktion, die das Ergebnis speichert.
func recordAlerts(ctx context.Context, tx *sql.Tx, agentID string, r protocol.Result) error {
	var name string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM jobs WHERE id = ?`, r.CommandID).Scan(&name); err != nil {
		return err
	}
	var pkgs []protocol.PackageResult
	switch protocol.Name(name) {
	case protocol.CmdRunNow:
		var d protocol.RunData
		if json.Unmarshal(r.Data, &d) != nil || d.Winget == nil {
			return nil
		}
		pkgs = d.Winget.Packages
	case protocol.CmdWingetUpgrade, protocol.CmdWingetReinstall, protocol.CmdWingetInstall, protocol.CmdWingetUninstall:
		var d protocol.UpgradeData
		if json.Unmarshal(r.Data, &d) != nil {
			return nil
		}
		pkgs = []protocol.PackageResult{d.Package}
	default:
		return nil
	}
	at := r.FinishedAt
	if at.IsZero() {
		at = time.Now()
	}
	for _, p := range pkgs {
		kind := ""
		switch {
		case p.Missing():
			kind = AlertMissing
		case p.Error == protocol.ErrCodeInterrupted && (p.Step == protocol.StepUninstall || p.Step == protocol.StepInstall || p.Step == protocol.StepRestore):
			kind = AlertInterrupted
		}
		if kind == "" || !protocol.ValidPackageID(p.ID) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO package_alerts(agent_id, package_id, name, job_id, kind, detail, created_at)
			VALUES(?,?,?,?,?,?,?) ON CONFLICT(job_id, package_id) DO NOTHING`,
			agentID, p.ID, clean(p.Name, 256), r.CommandID, kind, clean(p.Detail, 500), ms(at)); err != nil {
			return err
		}
	}
	return nil
}

// resolveAlertsByInventory erledigt Hinweise, deren Paket ein Inventar
// zeigt, das nach dem Hinweis erhoben wurde.
func resolveAlertsByInventory(ctx context.Context, tx *sql.Tx, agentID string, collected time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE package_alerts SET resolved_at = ?, resolved_by = 'inventar'
		WHERE agent_id = ? AND resolved_at IS NULL AND created_at < ?
		AND lower(package_id) IN (SELECT lower(package_id) FROM inventory WHERE agent_id = ?)`,
		ms(collected), agentID, ms(collected), agentID)
	return err
}

// PackageAlert ist ein offener Hinweis auf ein fehlendes Programm.
type PackageAlert struct {
	ID        int64
	AgentID   string
	Hostname  string
	PackageID string
	Name      string
	JobID     string
	Kind      string
	Detail    string
	CreatedAt time.Time
}

// OpenAlerts liefert alle offenen Hinweise aktiver PCs, neueste zuerst.
func (s *Store) OpenAlerts(ctx context.Context) ([]PackageAlert, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT p.id, p.agent_id, a.hostname, p.package_id, p.name, p.job_id, p.kind, p.detail, p.created_at
		FROM package_alerts p JOIN agents a ON a.id = p.agent_id
		WHERE p.resolved_at IS NULL AND a.status = 'active' ORDER BY p.created_at DESC, p.id DESC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PackageAlert
	for rows.Next() {
		var a PackageAlert
		var created int64
		if err := rows.Scan(&a.ID, &a.AgentID, &a.Hostname, &a.PackageID, &a.Name, &a.JobID, &a.Kind, &a.Detail, &created); err != nil {
			return nil, err
		}
		a.CreatedAt = time.UnixMilli(created).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// ResolveAlert markiert einen Hinweis als erledigt.
func (s *Store) ResolveAlert(ctx context.Context, a Actor, id int64, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var agentID, pkg string
	err = tx.QueryRowContext(ctx, `SELECT agent_id, package_id FROM package_alerts WHERE id = ? AND resolved_at IS NULL`, id).Scan(&agentID, &pkg)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE package_alerts SET resolved_at = ?, resolved_by = ? WHERE id = ?`, ms(now), a.User, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "alert.resolve", agentID, pkg); err != nil {
		return err
	}
	return tx.Commit()
}

// Freigabe für Uninstall-Install

// PackageFlag ist die Freigabe eines Pakets.
type PackageFlag struct {
	PackageID     string
	ReinstallAuto bool
	Note          string
	UpdatedAt     time.Time
	UpdatedBy     string
}

// PackageFlags liefert alle Pakete mit Eintrag, nach ID sortiert.
func (s *Store) PackageFlags(ctx context.Context) ([]PackageFlag, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT package_id, reinstall_auto, note, updated_at, updated_by FROM package_flags ORDER BY lower(package_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PackageFlag
	for rows.Next() {
		var f PackageFlag
		var at int64
		if err := rows.Scan(&f.PackageID, &f.ReinstallAuto, &f.Note, &at, &f.UpdatedBy); err != nil {
			return nil, err
		}
		f.UpdatedAt = time.UnixMilli(at).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// ReinstallAutoIDs liefert die Pakete mit Freigabe für automatisches
// Uninstall-Install, höchstens protocol.MaxReinstall.
func (s *Store) ReinstallAutoIDs(ctx context.Context) ([]string, error) {
	flags, err := s.PackageFlags(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, f := range flags {
		if f.ReinstallAuto && protocol.ValidPackageID(f.PackageID) && len(out) < protocol.MaxReinstall {
			out = append(out, f.PackageID)
		}
	}
	return out, nil
}

// SetReinstallAuto schaltet die Freigabe für ein Paket.
func (s *Store) SetReinstallAuto(ctx context.Context, a Actor, pkg string, on bool, note string, now time.Time) error {
	if !protocol.ValidPackageID(pkg) {
		return fmt.Errorf("%w: Paket-ID", protocol.ErrInvalidParams)
	}
	note = clean(strings.TrimSpace(note), 200)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if on {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM package_flags WHERE reinstall_auto = 1 AND package_id <> ?`, pkg).Scan(&n); err != nil {
			return err
		}
		if n >= protocol.MaxReinstall {
			return fmt.Errorf("höchstens %d Pakete freigeben", protocol.MaxReinstall)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO package_flags(package_id, reinstall_auto, note, updated_at, updated_by) VALUES(?,?,?,?,?)
		ON CONFLICT(package_id) DO UPDATE SET reinstall_auto = excluded.reinstall_auto, note = excluded.note,
		updated_at = excluded.updated_at, updated_by = excluded.updated_by`, pkg, on, note, ms(now), a.User); err != nil {
		return err
	}
	action := "package.reinstall_auto.off"
	if on {
		action = "package.reinstall_auto.on"
	}
	if err := audit(ctx, tx, now, a, action, pkg, note); err != nil {
		return err
	}
	return tx.Commit()
}

// Inventar je Paket

// PackageSummary ist ein Paket aus winget mit der Zahl der PCs.
type PackageSummary struct {
	ID      string
	Name    string
	PCs     int
	Updates int
}

// PackageSummaries fasst das Inventar aktiver PCs je Paket aus winget
// zusammen. filter sucht in ID und Name.
func (s *Store) PackageSummaries(ctx context.Context, filter string, limit int) ([]PackageSummary, error) {
	q := `SELECT min(i.package_id), max(i.name), count(DISTINCT i.agent_id), count(DISTINCT CASE WHEN i.update_available = 1 THEN i.agent_id END)
		FROM inventory i JOIN agents a ON a.id = i.agent_id
		WHERE a.status = 'active' AND i.source = 'winget'`
	args := []any{}
	if f := strings.TrimSpace(filter); f != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(f)) + "%"
		q += ` AND (lower(i.package_id) LIKE ? ESCAPE '\' OR lower(i.name) LIKE ? ESCAPE '\')`
		args = append(args, like, like)
	}
	q += ` GROUP BY lower(i.package_id) ORDER BY lower(max(i.name)), lower(min(i.package_id)) LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PackageSummary
	for rows.Next() {
		var p PackageSummary
		if err := rows.Scan(&p.ID, &p.Name, &p.PCs, &p.Updates); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// OpenPackage ist ein offenes Programm-Update eines PCs.
type OpenPackage struct {
	AgentID   string
	PackageID string
	Name      string
	Installed string
	Available string
}

// OpenPackages liefert die offenen Programm-Updates aller aktiven PCs, wie
// Stats sie zählt: nur aus winget und ohne MSIX. Ausnahmen prüft der Aufrufer.
func (s *Store) OpenPackages(ctx context.Context) ([]OpenPackage, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT i.agent_id, i.package_id, i.name, i.installed_version, i.available_version
		FROM inventory i JOIN agents a ON a.id = i.agent_id
		WHERE a.status = 'active' AND i.update_available = 1 AND i.source = 'winget' AND i.installer_type <> 'msix'
		ORDER BY i.agent_id, i.package_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenPackage
	for rows.Next() {
		var p OpenPackage
		if err := rows.Scan(&p.AgentID, &p.PackageID, &p.Name, &p.Installed, &p.Available); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PackageInstall ist ein PC, auf dem ein Paket installiert ist.
type PackageInstall struct {
	AgentID          string
	Hostname         string
	PackageID        string
	Name             string
	Source           string
	InstalledVersion string
	AvailableVersion string
	UpdateAvailable  bool
	InstallerType    string
}

// PackageInstalls liefert die aktiven PCs, deren Inventar das Paket zeigt.
// Groß- und Kleinschreibung zählt nicht, wie bei winget.
func (s *Store) PackageInstalls(ctx context.Context, pkg string) ([]PackageInstall, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT i.agent_id, a.hostname, i.package_id, i.name, i.source, i.installed_version,
		i.available_version, i.update_available, i.installer_type
		FROM inventory i JOIN agents a ON a.id = i.agent_id
		WHERE a.status = 'active' AND lower(i.package_id) = lower(?) ORDER BY lower(a.hostname), i.agent_id`, pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PackageInstall
	for rows.Next() {
		var p PackageInstall
		if err := rows.Scan(&p.AgentID, &p.Hostname, &p.PackageID, &p.Name, &p.Source, &p.InstalledVersion,
			&p.AvailableVersion, &p.UpdateAvailable, &p.InstallerType); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Aufträge je Paket

// SoftwareJob ist ein Software-Auftrag mit dem Namen des PCs.
type SoftwareJob struct {
	Job
	Hostname  string
	PackageID string
}

// SoftwareJobs liefert die neuesten Software-Aufträge, optional nur eines
// Pakets, mit Ergebnisdaten.
func (s *Store) SoftwareJobs(ctx context.Context, pkg string, limit int) ([]SoftwareJob, error) {
	q := `SELECT j.id, j.agent_id, coalesce(a.hostname, ''), j.package_id, j.name, j.params, j.issued_at, j.expires_at, j.status,
		j.created_by, j.delivered_at, j.error, j.detail, j.started_at, j.finished_at, j.result
		FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id
		WHERE j.name IN ('winget.install', 'winget.uninstall', 'winget.reinstall', 'winget.upgrade')`
	args := []any{}
	if pkg != "" {
		q += ` AND lower(j.package_id) = lower(?)`
		args = append(args, pkg)
	}
	q += ` ORDER BY j.issued_at DESC, j.id LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SoftwareJob
	for rows.Next() {
		var j SoftwareJob
		var name, params string
		var issued, expires, delivered, started, finished sql.NullInt64
		if err := rows.Scan(&j.Command.ID, &j.AgentID, &j.Hostname, &j.PackageID, &name, &params, &issued, &expires, &j.Status,
			&j.CreatedBy, &delivered, &j.Error, &j.Detail, &started, &finished, &j.Result); err != nil {
			return nil, err
		}
		j.Command.Name = protocol.Name(name)
		if params != "" {
			j.Command.Params = json.RawMessage(params)
		}
		j.Command.IssuedAt, j.Command.ExpiresAt = fromMS(issued), fromMS(expires)
		j.DeliveredAt, j.StartedAt, j.FinishedAt = fromMS(delivered), fromMS(started), fromMS(finished)
		out = append(out, j)
	}
	return out, rows.Err()
}

// OpenPackageJob meldet, ob für den PC schon ein offener Auftrag mit diesem
// Befehl und Paket besteht.
func (s *Store) OpenPackageJob(ctx context.Context, agentID string, name protocol.Name, pkg string, now time.Time) (bool, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE agent_id = ? AND name = ? AND lower(package_id) = lower(?)
		AND status IN ('pending', 'delivered', 'accepted') AND expires_at > ?`, agentID, string(name), pkg, ms(now)).Scan(&n)
	return n > 0, err
}

// ExpireJobs setzt Aufträge, die nie abgeholt oder nie bestätigt wurden, nach
// ihrer Ablaufzeit auf verfallen. Sonst blieben Aufträge an PCs, die nicht
// mehr eingeschaltet werden, für immer „wartend“ (E17: sichtbar verfallen).
// Ein zugestellter Auftrag, den der Agent schon angenommen hat, bleibt
// unberührt; sein Ergebnis kommt nach.
func (s *Store) ExpireJobs(ctx context.Context, now time.Time) (int, error) {
	res, err := s.w.ExecContext(ctx, `UPDATE jobs SET status = 'expired'
		WHERE status IN ('pending', 'delivered') AND expires_at <= ?`, ms(now))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// CancelJob bricht einen Auftrag ab, solange ihn der Agent noch nicht
// abgeholt hat. Danach entscheidet der Agent; ein Abbruch wäre dann nur
// scheinbar.
func (s *Store) CancelJob(ctx context.Context, a Actor, id string, now time.Time) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var agentID, name, params string
	err = tx.QueryRowContext(ctx, `SELECT agent_id, name, params FROM jobs WHERE id = ? AND status = 'pending'`, id).Scan(&agentID, &name, &params)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE id = ?`, ms(now), id); err != nil {
		return err
	}
	if err := audit(ctx, tx, now, a, "job.cancel", agentID, fmt.Sprintf("%s %s %s", id, name, params)); err != nil {
		return err
	}
	return tx.Commit()
}
