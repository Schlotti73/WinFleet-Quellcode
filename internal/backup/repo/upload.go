package repo

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Annahme von Sicherungen der PCs (S7, B3 Teil 2). Ein PC gleicht nur gegen
// seine eigenen Chunks ab (I12): die seiner Stände (refs) und die seines
// noch nicht abgeschlossenen Laufs (pending). Gespeichert wird trotzdem über
// alle PCs dedupliziert (S1).

// PendingMaxAge: So lange zählen Chunks eines nicht abgeschlossenen Laufs als
// genutzt. Eine erste Sicherung über mehrere Fenster schließt in der Regel
// binnen weniger Tage ab; ein PC, der danach nie wieder sichert, gibt seine
// Uploads so wieder frei.
const PendingMaxAge = 30 * 24 * time.Hour

// ErrNotOwn: Ein Manifest nennt einen Chunk, den der PC weder in einem Stand
// noch im laufenden Lauf hat. Sonst könnte ein PC mit erratenen Hashes
// prüfen, ob ein anderer PC eine bestimmte Datei hat.
var ErrNotOwn = errors.New("Chunk gehört nicht zu diesem PC")

// ErrForeignPC: Das Manifest nennt einen anderen PC als den, der es sendet.
var ErrForeignPC = errors.New("Manifest eines anderen PCs")

const ownExpr = `(EXISTS (SELECT 1 FROM refs r WHERE r.hash = b.hash AND r.pc = ?1)
	OR EXISTS (SELECT 1 FROM pending q WHERE q.hash = b.hash AND q.pc = ?1))`

// HaveFor meldet je Hash, ob der PC ihn schon hat: im Index, nicht in einem
// vorgemerkten Pack und als eigener Chunk (I12).
func (x *Index) HaveFor(ctx context.Context, pc backup.ID, hashes []backup.Hash) ([]bool, error) {
	stmt, err := x.r.PrepareContext(ctx, `SELECT 1 FROM blobs b WHERE b.hash = ?2
		AND NOT EXISTS (SELECT 1 FROM condemned c WHERE c.pack = b.pack) AND `+ownExpr)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]bool, len(hashes))
	for i, h := range hashes {
		var one int
		switch err := stmt.QueryRowContext(ctx, pc.String(), h[:]).Scan(&one); {
		case err == nil:
			out[i] = true
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
	}
	return out, nil
}

// AddPending vermerkt Chunks als vom PC im laufenden Lauf genutzt.
func (x *Index) AddPending(ctx context.Context, pc backup.ID, hashes []backup.Hash, now time.Time) error {
	if len(hashes) == 0 {
		return nil
	}
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO pending(hash, pc, since) VALUES(?,?,?)
		ON CONFLICT(hash, pc) DO UPDATE SET since = excluded.since`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range hashes {
		if _, err := stmt.ExecContext(ctx, h[:], pc.String(), now.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PendingCount zählt die Chunks im laufenden Lauf des PCs.
func (x *Index) PendingCount(ctx context.Context, pc backup.ID) (int64, error) {
	var n int64
	err := x.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM pending WHERE pc = ?`, pc.String()).Scan(&n)
	return n, err
}

func (x *Index) expirePending(ctx context.Context, before time.Time) (int64, error) {
	res, err := x.w.ExecContext(ctx, `DELETE FROM pending WHERE since < ?`, before.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CommitAs schließt einen Stand des PCs pc ab (S7, Schritt „Stand
// abschließen“). Anders als Commit verlangt es, dass das Manifest diesen PC
// nennt, nicht in der Zukunft liegt und nur eigene Chunks enthält (refs
// oder pending des PCs). Danach ist pending des PCs leer. sum ist der
// SHA-256 des ganzen Manifests, den der Server dem Agent beim nächsten
// Lauf nennt (I22).
func (s *Store) CommitAs(ctx context.Context, pc backup.ID, man []backup.Hash, now time.Time) (snap Snapshot, sum backup.Hash, err error) {
	if len(man) == 0 {
		return Snapshot{}, sum, errors.New("Stand ohne Manifest")
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, sum, err
	}
	defer tx.Rollback()
	own, err := tx.PrepareContext(ctx, `SELECT 1 FROM blobs b WHERE b.hash = ?2 AND `+ownExpr)
	if err != nil {
		return Snapshot{}, sum, err
	}
	defer own.Close()
	check := func(h backup.Hash) error {
		var one int
		switch err := own.QueryRowContext(ctx, pc.String(), h[:]).Scan(&one); {
		case errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("%w: %s", ErrNotOwn, h)
		case err != nil:
			return err
		}
		return nil
	}
	for _, h := range man {
		if err := check(h); err != nil {
			return Snapshot{}, sum, err
		}
	}
	hasher := sha256.New()
	mr, err := manifest.NewReader(io.TeeReader(s.Open(ctx, man), hasher))
	if err != nil {
		return Snapshot{}, sum, err
	}
	h := mr.Header()
	if h.PC != pc {
		return Snapshot{}, sum, fmt.Errorf("%w: %s", ErrForeignPC, h.PC)
	}
	if h.Created.After(now.Add(time.Hour)) {
		return Snapshot{}, sum, fmt.Errorf("Stand %s liegt in der Zukunft (%s)", h.Snapshot, h.Created.UTC().Format(time.RFC3339))
	}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Snapshot{}, sum, err
		}
		for _, c := range e.Chunks {
			if err := check(c); err != nil {
				return Snapshot{}, sum, err
			}
		}
	}
	copy(sum[:], hasher.Sum(nil))
	// Eintragen wie Commit, in derselben Transaktion.
	snap, err = s.commitTx(ctx, tx, man)
	if err != nil {
		return Snapshot{}, sum, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM pending WHERE pc = ?`, pc.String()); err != nil {
		return Snapshot{}, sum, err
	}
	return snap, sum, tx.Commit()
}
