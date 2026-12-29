package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// StoragePoint ist der Messpunkt eines Tages für den Zeitverlauf der Seite
// Speicher (B4).
type StoragePoint struct {
	Day       string    // 2006-01-02, Ortszeit des Servers
	At        time.Time // Stand von backup/health.json
	Snapshots int
	Logical   int64 // Daten in allen Ständen
	Unique    int64 // nach Deduplizierung
	Stored    int64 // gespeichert
	Packs     int
	Used      int64 // belegt auf dem Laufwerk, 0 wenn unbekannt
	Total     int64 // Größe des Laufwerks, 0 wenn unbekannt
	PCs       []StoragePointPC
}

// StoragePointPC ist der Anteil eines PCs an einem Messpunkt.
type StoragePointPC struct {
	PC        string // Hex-ID
	Snapshots int
	Logical   int64
	Own       int64
	Shared    int64
}

// StoragePointAt liefert den Stand des Messpunkts eines Tages, null ohne
// Messpunkt.
func (s *Store) StoragePointAt(ctx context.Context, day string) (time.Time, error) {
	var at sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT at FROM storage_history WHERE day = ?`, day).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return fromMS(at), err
}

// SaveStoragePoint schreibt den Messpunkt eines Tages und ersetzt einen
// früheren desselben Tages samt seiner Werte je PC.
func (s *Store) SaveStoragePoint(ctx context.Context, p StoragePoint) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM storage_history WHERE day = ?`, p.Day); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO storage_history(day, at, snapshots, logical, uniq, stored, packs, used, total) VALUES(?,?,?,?,?,?,?,?,?)`,
		p.Day, ms(p.At), p.Snapshots, p.Logical, p.Unique, p.Stored, p.Packs, p.Used, p.Total); err != nil {
		return err
	}
	for _, c := range p.PCs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO storage_history_pc(day, pc, snapshots, logical, own, shared) VALUES(?,?,?,?,?,?)`,
			p.Day, c.PC, c.Snapshots, c.Logical, c.Own, c.Shared); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// StorageHistory liefert alle Messpunkte, ältester zuerst; mit pcs auch die
// Werte je PC.
func (s *Store) StorageHistory(ctx context.Context, pcs bool) ([]StoragePoint, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT day, at, snapshots, logical, uniq, stored, packs, used, total FROM storage_history ORDER BY day`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoragePoint
	idx := map[string]int{}
	for rows.Next() {
		var p StoragePoint
		var at sql.NullInt64
		if err := rows.Scan(&p.Day, &at, &p.Snapshots, &p.Logical, &p.Unique, &p.Stored, &p.Packs, &p.Used, &p.Total); err != nil {
			return nil, err
		}
		p.At = fromMS(at)
		idx[p.Day] = len(out)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil || !pcs {
		return out, err
	}
	rows.Close()
	prow, err := s.r.QueryContext(ctx,
		`SELECT day, pc, snapshots, logical, own, shared FROM storage_history_pc ORDER BY day, pc`)
	if err != nil {
		return nil, err
	}
	defer prow.Close()
	for prow.Next() {
		var day string
		var c StoragePointPC
		if err := prow.Scan(&day, &c.PC, &c.Snapshots, &c.Logical, &c.Own, &c.Shared); err != nil {
			return nil, err
		}
		if i, ok := idx[day]; ok {
			out[i].PCs = append(out[i].PCs, c)
		}
	}
	return out, prow.Err()
}
