package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Zustände einer Markierung beim Server (I13).
const (
	MarkerPending   = "pending"
	MarkerConfirmed = "confirmed"
	// MarkerRejected: abgelehnt oder Bestätigung zurückgenommen. Der Ordner
	// wird gesichert, und die Markierung meldet sich nicht erneut, solange
	// Pfad und Inhalt gleich bleiben.
	MarkerRejected = "rejected"
)

// ErrTooManyMarkers: Mehr Markierungen nimmt die Sicherungs-Policy eines PCs
// nicht auf (protocol.MaxBackupMarkers).
var ErrTooManyMarkers = errors.New("zu viele bestätigte Markierungen")

// BackupMarker ist eine Markierungsdatei eines PCs oder, mit leerer
// AgentID, des Servers.
type BackupMarker struct {
	AgentID     string
	Marker      protocol.Marker
	Label       string // Volume, wie der PC es nennt, etwa "C:"
	Content     string
	State       string
	Files       int64
	Bytes       int64
	SeenAt      time.Time
	ConfirmedAt time.Time // auch für die Ablehnung
	ConfirmedBy string
}

// NoteBackupMarkers nimmt die wartenden Markierungen aus dem Bericht eines
// Laufs auf. Bestätigte und abgelehnte bleiben, wie sie sind; eine geänderte
// Datei hat einen anderen SHA-256 und wartet als neue Markierung. Mit
// complete kommt der Bericht von einem abgeschlossenen Lauf: Wartende, die er
// nicht mehr nennt, gibt es auf dem PC nicht mehr, und sie verschwinden.
func (s *Store) NoteBackupMarkers(ctx context.Context, agentID string, list []protocol.BackupMarker, complete bool, now time.Time) error {
	// Ein voller Bericht kann Markierungen weglassen.
	complete = complete && len(list) < protocol.MaxReportMarkers
	if agentID == "" || (len(list) == 0 && !complete) {
		return nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type key struct{ volume, path, sha string }
	seen := map[key]bool{}
	for _, m := range list {
		if m.State != protocol.MarkerPending || m.SHA256 == "" {
			continue
		}
		if (protocol.Marker{Volume: m.Volume, Path: m.Path, SHA256: m.SHA256}).Validate() != nil {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO backup_markers(agent_id, volume, path, path_key, sha256, label, content, state, files, bytes, seen_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(agent_id, volume, path_key, sha256) DO UPDATE SET
				label = excluded.label, content = excluded.content, files = excluded.files, bytes = excluded.bytes, seen_at = excluded.seen_at`,
			agentID, m.Volume, m.Path, strings.ToLower(m.Path), m.SHA256, m.Label, m.Content, MarkerPending, m.Files, m.Bytes, ms(now)); err != nil {
			return err
		}
		seen[key{m.Volume, strings.ToLower(m.Path), m.SHA256}] = true
	}
	if complete {
		var gone []key
		rows, err := tx.QueryContext(ctx, `SELECT volume, path_key, sha256 FROM backup_markers WHERE agent_id = ? AND state = ?`, agentID, MarkerPending)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k key
			if err := rows.Scan(&k.volume, &k.path, &k.sha); err != nil {
				rows.Close()
				return err
			}
			if !seen[k] {
				gone = append(gone, k)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, k := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM backup_markers WHERE agent_id = ? AND volume = ? AND path_key = ? AND sha256 = ?`,
				agentID, k.volume, k.path, k.sha); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// BackupMarkers liefert die Markierungen eines PCs, mit agentID "" die des
// Servers, mit "*" alle.
func (s *Store) BackupMarkers(ctx context.Context, agentID string) ([]BackupMarker, error) {
	q := `SELECT agent_id, volume, path, sha256, label, content, state, files, bytes, seen_at, confirmed_at, confirmed_by FROM backup_markers`
	var args []any
	if agentID != "*" {
		q += ` WHERE agent_id = ?`
		args = append(args, agentID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY agent_id, volume, path_key, sha256`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupMarker
	for rows.Next() {
		var m BackupMarker
		var seen int64
		var conf sql.NullInt64
		if err := rows.Scan(&m.AgentID, &m.Marker.Volume, &m.Marker.Path, &m.Marker.SHA256, &m.Label, &m.Content, &m.State, &m.Files, &m.Bytes,
			&seen, &conf, &m.ConfirmedBy); err != nil {
			return nil, err
		}
		m.SeenAt, m.ConfirmedAt = time.UnixMilli(seen).UTC(), fromMS(conf)
		out = append(out, m)
	}
	return out, rows.Err()
}

func markerTarget(agentID string, m protocol.Marker) string {
	return agentID + " " + m.Volume + " " + m.Path + " " + m.SHA256
}

// ConfirmBackupMarker bestätigt eine gemeldete Markierung; danach nimmt die
// Sicherungs-Policy des PCs sie auf.
func (s *Store) ConfirmBackupMarker(ctx context.Context, a Actor, agentID string, m protocol.Marker, now time.Time) error {
	return s.changeMarker(ctx, a, agentID, m, now, "backup.marker.confirm", MarkerConfirmed)
}

// RejectBackupMarker lehnt eine gemeldete Markierung ab oder nimmt ihre
// Bestätigung zurück; der Ordner wird gesichert.
func (s *Store) RejectBackupMarker(ctx context.Context, a Actor, agentID string, m protocol.Marker, now time.Time) error {
	return s.changeMarker(ctx, a, agentID, m, now, "backup.marker.reject", MarkerRejected)
}

// RemoveBackupMarker löscht den Eintrag einer Markierung eines PCs; der
// Ordner wird wieder gesichert, und liegt die Datei noch dort, meldet der
// nächste Lauf sie neu. Die des Servers trägt der Server selbst ein.
func (s *Store) RemoveBackupMarker(ctx context.Context, a Actor, agentID string, m protocol.Marker, now time.Time) error {
	return s.changeMarker(ctx, a, agentID, m, now, "backup.marker.remove", "")
}

// changeMarker setzt den Zustand einer Markierung, mit leerem state löscht es
// sie. Das Audit-Log nennt auch ihren Inhalt und den bisherigen Zustand.
func (s *Store) changeMarker(ctx context.Context, a Actor, agentID string, m protocol.Marker, now time.Time, action, state string) error {
	if agentID == "" {
		return ErrNotFound
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const where = ` WHERE agent_id = ? AND volume = ? AND path_key = ? AND sha256 = ?`
	id := []any{agentID, m.Volume, strings.ToLower(m.Path), m.SHA256}
	var old, content string
	err = tx.QueryRowContext(ctx, `SELECT path, state, content FROM backup_markers`+where, id...).Scan(&m.Path, &old, &content)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if state != "" && state == old {
		return nil
	}
	if state == MarkerConfirmed {
		// Die des Servers stehen in jeder Policy und gehen vor.
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_markers WHERE state = ? AND agent_id IN ('', ?)`, MarkerConfirmed, agentID).Scan(&n); err != nil {
			return err
		}
		if n >= protocol.MaxBackupMarkers {
			return ErrTooManyMarkers
		}
	}
	if state == "" {
		_, err = tx.ExecContext(ctx, `DELETE FROM backup_markers`+where, id...)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE backup_markers SET state = ?, confirmed_at = ?, confirmed_by = ?`+where,
			append([]any{state, ms(now), a.User}, id...)...)
	}
	if err != nil {
		return err
	}
	detail := "vorher " + old + ", Inhalt " + strconv.Quote(content)
	if err := audit(ctx, tx, now, a, action, markerTarget(agentID, m), detail); err != nil {
		return err
	}
	return tx.Commit()
}

// ServerBackupMarker ist eine Markierung des Servers mit ihrem Inhalt.
type ServerBackupMarker struct {
	Marker  protocol.Marker
	Content string
}

// SetServerBackup ersetzt die Markierungen des Servers, die Volumes von
// Repository und Kopie und den öffentlichen Schlüssel für die
// Guardian-Zertifikate (leer: keiner). Es schreibt nur, wenn sich etwas
// ändert, und meldet das.
func (s *Store) SetServerBackup(ctx context.Context, markers []ServerBackupMarker, volumes []string, guardianKey string, now time.Time) (bool, error) {
	oldM, err := s.BackupMarkers(ctx, "")
	if err != nil {
		return false, err
	}
	oldV, err := s.ServerBackupVolumes(ctx)
	if err != nil {
		return false, err
	}
	key := func(m protocol.Marker) string { return m.Volume + "|" + strings.ToLower(m.Path) + "|" + m.SHA256 }
	var a, b []string
	for _, m := range oldM {
		a = append(a, key(m.Marker))
	}
	for _, m := range markers {
		b = append(b, key(m.Marker))
	}
	slices.Sort(a)
	slices.Sort(b)
	nv := slices.Clone(volumes)
	slices.Sort(nv)
	nv = slices.Compact(nv)
	oldK, err := s.ServerGuardianKey(ctx)
	if err != nil {
		return false, err
	}
	if slices.Equal(a, slices.Compact(b)) && slices.Equal(oldV, nv) && oldK == guardianKey {
		return false, nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM backup_markers WHERE agent_id = ''`); err != nil {
		return false, err
	}
	for _, m := range markers {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_markers(agent_id, volume, path, path_key, sha256, content, state, seen_at, confirmed_at, confirmed_by)
			VALUES('',?,?,?,?,?,?,?,?,'server')`, m.Marker.Volume, m.Marker.Path, strings.ToLower(m.Marker.Path), m.Marker.SHA256, m.Content,
			MarkerConfirmed, ms(now), ms(now)); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM backup_server_volumes`); err != nil {
		return false, err
	}
	for _, v := range nv {
		if _, err := tx.ExecContext(ctx, `INSERT INTO backup_server_volumes(volume) VALUES(?)`, v); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM backup_server_keys`); err != nil {
		return false, err
	}
	if guardianKey != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO backup_server_keys(name, value) VALUES('guardian', ?)`, guardianKey); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ServerGuardianKey liefert den öffentlichen Schlüssel für die
// Guardian-Zertifikate (I24), leer ohne.
func (s *Store) ServerGuardianKey(ctx context.Context) (string, error) {
	var k string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM backup_server_keys WHERE name = 'guardian'`).Scan(&k)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return k, err
}

// ServerBackupVolumes liefert die Volumes von Repository und Kopie, sortiert.
func (s *Store) ServerBackupVolumes(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT volume FROM backup_server_volumes ORDER BY volume`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ConfirmedBackupMarkers liefert die bestätigten Markierungen je PC; die des
// Servers stehen unter "".
func (s *Store) ConfirmedBackupMarkers(ctx context.Context) (map[string][]protocol.Marker, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT agent_id, volume, path, sha256 FROM backup_markers WHERE state = ?
		ORDER BY agent_id, volume, path_key, sha256`, MarkerConfirmed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]protocol.Marker{}
	for rows.Next() {
		var id string
		var m protocol.Marker
		if err := rows.Scan(&id, &m.Volume, &m.Path, &m.SHA256); err != nil {
			return nil, err
		}
		out[id] = append(out[id], m)
	}
	return out, rows.Err()
}
