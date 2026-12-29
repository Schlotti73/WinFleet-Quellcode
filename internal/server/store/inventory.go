package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// SaveInventory ersetzt das Inventar des Agents. Ein Stand, der nicht neuer
// ist als der gespeicherte, wird ignoriert; so schadet ein verspätet
// nachgelieferter alter Stand nicht. Gemeldet wird, ob gespeichert wurde.
func (s *Store) SaveInventory(ctx context.Context, agentID string, inv protocol.Inventory) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var at sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT inventory_at FROM agents WHERE id = ?`, agentID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if at.Valid && ms(inv.CollectedAt) <= at.Int64 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM inventory WHERE agent_id = ?`, agentID); err != nil {
		return false, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO inventory(agent_id, package_id, name, source, installed_version,
		available_version, update_available, installer_type, size, size_from, measured_at, removal) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	for _, p := range inv.Packages {
		var measured any
		if !p.MeasuredAt.IsZero() {
			measured = ms(p.MeasuredAt)
		}
		if _, err := stmt.ExecContext(ctx, agentID, p.ID, p.Name, p.Source, p.InstalledVersion, p.AvailableVersion,
			p.UpdateAvailable, p.InstallerType, p.Size, p.SizeFrom, measured, p.Removal); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET inventory_at = ? WHERE id = ?`, ms(inv.CollectedAt), agentID); err != nil {
		return false, err
	}
	if err := resolveAlertsByInventory(ctx, tx, agentID, inv.CollectedAt); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Inventory liefert das gespeicherte Inventar des Agents, sortiert nach Name.
// Ohne Inventar ist die Zeit die Nullzeit.
func (s *Store) Inventory(ctx context.Context, agentID string) (protocol.Inventory, error) {
	var inv protocol.Inventory
	var at sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT inventory_at FROM agents WHERE id = ?`, agentID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return inv, ErrNotFound
	}
	if err != nil {
		return inv, err
	}
	inv.CollectedAt = fromMS(at)
	rows, err := s.r.QueryContext(ctx, `SELECT package_id, name, source, installed_version, available_version, update_available, installer_type,
		size, size_from, measured_at, removal
		FROM inventory WHERE agent_id = ? ORDER BY name COLLATE NOCASE, package_id`, agentID)
	if err != nil {
		return inv, err
	}
	defer rows.Close()
	inv.Packages = []protocol.InventoryPackage{}
	for rows.Next() {
		var p protocol.InventoryPackage
		var measured sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Name, &p.Source, &p.InstalledVersion, &p.AvailableVersion, &p.UpdateAvailable, &p.InstallerType,
			&p.Size, &p.SizeFrom, &measured, &p.Removal); err != nil {
			return inv, err
		}
		p.MeasuredAt = fromMS(measured)
		inv.Packages = append(inv.Packages, p)
	}
	return inv, rows.Err()
}
