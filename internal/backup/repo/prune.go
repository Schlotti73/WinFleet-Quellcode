package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Aufbewahrung mit Karenz (Datensicherung-Plan, Abschnitt 6):
//
//  1. Ein gelöschter Stand wandert nach deleted/ und zählt ab dann nicht
//     mehr als Nutzer seiner Chunks (refs).
//  2. Prune merkt Packs ohne genutzten Chunk vor (condemned) und packt
//     kaum genutzte Packs um; der alte Pack ist danach ungenutzt.
//  3. Nach der Karenz löscht Prune vorgemerkte Packs, die dann noch
//     ungenutzt sind, und die Dateien der gelöschten Stände.
//
// Bis dahin holt UndeleteSnapshot einen Stand zurück: Seine Chunks liegen
// noch in den vorgemerkten Packs, und der Index zeigt weiter auf sie.
//
// Laufende Sicherungen: Has meldet Chunks in vorgemerkten Packs als
// fehlend, und AddPack lenkt den Eintrag auf die neue Kopie um. Ob ein Pack
// ungenutzt ist, prüft Prune unmittelbar vor dem Löschen noch einmal in
// derselben Transaktion; Commit läuft über dieselbe schreibende Verbindung.

// DefaultGrace ist die Karenz aus S10.
const DefaultGrace = 7 * 24 * time.Hour

// DefaultRepackBelow: Ein Pack wird umgepackt, wenn weniger als dieser
// Anteil seiner Bytes noch genutzt wird.
const DefaultRepackBelow = 0.75

// Deleted ist ein gelöschter Stand in der Karenz.
type Deleted struct {
	Snapshot
	Deleted time.Time
}

func (r *Repo) deletedPath(id backup.ID, at time.Time) string {
	return filepath.Join(r.root, "deleted", id.String()+"-"+strconv.FormatInt(at.UnixMilli(), 10)+".snap")
}

type deletedFile struct {
	ID backup.ID
	At time.Time
}

// listDeleted liefert die Dateien unter deleted/.
func (r *Repo) listDeleted() ([]deletedFile, error) {
	files, err := os.ReadDir(filepath.Join(r.root, "deleted"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []deletedFile
	for _, f := range files {
		base, ok := strings.CutSuffix(f.Name(), ".snap")
		if !ok {
			continue
		}
		idPart, msPart, ok := strings.Cut(base, "-")
		if !ok {
			continue
		}
		id, err := backup.ParseID(idPart)
		if err != nil {
			continue
		}
		ms, err := strconv.ParseInt(msPart, 10, 64)
		if err != nil {
			continue
		}
		out = append(out, deletedFile{id, time.UnixMilli(ms).UTC()})
	}
	return out, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// querySnapshots liest Stände aus snapshots oder deleted.
func querySnapshots(ctx context.Context, q querier, table, where string, args ...any) ([]Deleted, error) {
	cols := `id, pc, created, revision, files, size, manifest`
	if table == "deleted" {
		cols += `, deleted`
	} else {
		cols += `, 0`
	}
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM `+table+` `+where+` ORDER BY created, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deleted
	for rows.Next() {
		var d Deleted
		var id, pc string
		var created, deleted int64
		var man []byte
		if err := rows.Scan(&id, &pc, &created, &d.Revision, &d.Files, &d.Size, &man, &deleted); err != nil {
			return nil, err
		}
		if d.ID, err = backup.ParseID(id); err != nil {
			return nil, err
		}
		if d.PC, err = backup.ParseID(pc); err != nil {
			return nil, err
		}
		d.Created = time.UnixMilli(created).UTC()
		if deleted != 0 {
			d.Deleted = time.UnixMilli(deleted).UTC()
		}
		if d.Manifest, err = unpackHashes(man); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func putDeletedTx(ctx context.Context, tx *sql.Tx, s Snapshot, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO deleted(id, pc, created, revision, files, size, manifest, deleted) VALUES(?,?,?,?,?,?,?,?)`,
		s.ID.String(), s.PC.String(), s.Created.UnixMilli(), s.Revision, s.Files, s.Size, packHashes(s.Manifest), at.UnixMilli())
	return err
}

// recomputeRefs gleicht die genutzten Chunks eines PCs an seine verbliebenen
// Stände an. Lässt sich ein Manifest nicht lesen, bricht es ab: Ohne seine
// Einträge würde das Aufräumen Chunks eines beschädigten, aber teilweise
// noch lesbaren Stands freigeben. Den beschädigten Stand selbst zu löschen
// geht, denn er zählt dann nicht mehr mit.
//
// Geschrieben wird nur der Unterschied; von einem Tag zum nächsten ist das
// ein kleiner Teil. Einen Eintrag, dessen Chunk nach einer Prüfung nicht
// mehr im Index steht, lässt es stehen, solange ein Stand ihn nennt: Kommt
// der Chunk wieder, gilt er so gleich als genutzt.
func (s *Store) recomputeRefs(ctx context.Context, tx *sql.Tx, pc backup.ID) error {
	snaps, err := querySnapshots(ctx, tx, "snapshots", "WHERE pc = ?", pc.String())
	if err != nil {
		return err
	}
	used := map[backup.Hash]bool{} // Wert: steht schon in refs
	mans := make([][]backup.Hash, len(snaps))
	for i, o := range snaps {
		mans[i] = o.Manifest
		for _, h := range o.Manifest {
			used[h] = false
		}
	}
	err = s.eachManifest(ctx, mans, func(_ int, hs []backup.Hash) {
		for _, h := range hs {
			used[h] = false
		}
	}, func(i int, _ manifest.Header, err error) error {
		if err != nil {
			return fmt.Errorf("Stand %s: %w", snaps[i].ID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	rows, err := tx.QueryContext(ctx, `SELECT hash FROM refs WHERE pc = ?`, pc.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	var drop []backup.Hash
	for rows.Next() {
		var b sql.RawBytes
		if err := rows.Scan(&b); err != nil {
			return err
		}
		if len(b) != len(backup.Hash{}) {
			return errors.New("Hash im Index beschädigt")
		}
		h := backup.Hash(b)
		if _, ok := used[h]; ok {
			used[h] = true
		} else {
			drop = append(drop, h)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	del, err := tx.PrepareContext(ctx, `DELETE FROM refs WHERE hash = ? AND pc = ?`)
	if err != nil {
		return err
	}
	defer del.Close()
	for _, h := range drop {
		if _, err := del.ExecContext(ctx, h[:], pc.String()); err != nil {
			return err
		}
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO refs(hash, pc) SELECT hash, ? FROM blobs WHERE hash = ?`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for h, ok := range used {
		if ok {
			continue
		}
		if _, err := ins.ExecContext(ctx, pc.String(), h[:]); err != nil {
			return err
		}
	}
	return nil
}

// DeleteSnapshots verschiebt Stände in die Karenz: erst die Dateien, dann
// der Index. Bricht es dazwischen ab, zählt der Stand weiter als genutzt,
// bis Prune den Index an die Dateien angleicht; Chunks gehen so nie
// verloren, solange eine Datei unter snapshots/ liegt.
func (s *Store) DeleteSnapshots(ctx context.Context, ids []backup.ID, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	now = now.Truncate(time.Millisecond)
	var snaps []Deleted
	for _, id := range ids {
		got, err := querySnapshots(ctx, s.Index.r, "snapshots", "WHERE id = ?", id.String())
		if err != nil {
			return err
		}
		if len(got) == 0 {
			return fmt.Errorf("Stand %s: %w", id, ErrNotFound)
		}
		snaps = append(snaps, got[0])
	}
	if err := os.MkdirAll(filepath.Join(s.Repo.root, "deleted"), 0o700); err != nil {
		return err
	}
	for _, d := range snaps {
		err := os.Rename(s.Repo.snapPath(d.ID), s.Repo.deletedPath(d.ID, now))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	pcs := map[backup.ID]bool{}
	for _, d := range snaps {
		if _, err := tx.ExecContext(ctx, `DELETE FROM snapshots WHERE id = ?`, d.ID.String()); err != nil {
			return err
		}
		if err := putDeletedTx(ctx, tx, d.Snapshot, now); err != nil {
			return err
		}
		pcs[d.PC] = true
	}
	for pc := range pcs {
		if err := s.recomputeRefs(ctx, tx, pc); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeletedSnapshots liefert die Stände in der Karenz, ältester zuerst.
func (s *Store) DeletedSnapshots(ctx context.Context) ([]Deleted, error) {
	return querySnapshots(ctx, s.Index.r, "deleted", "")
}

// UndeleteSnapshot holt einen Stand aus der Karenz zurück. Es prüft vorher,
// dass jeder Chunk noch im Index steht.
func (s *Store) UndeleteSnapshot(ctx context.Context, id backup.ID) (Snapshot, error) {
	got, err := querySnapshots(ctx, s.Index.r, "deleted", "WHERE id = ?", id.String())
	if err != nil {
		return Snapshot{}, err
	}
	if len(got) == 0 {
		return Snapshot{}, fmt.Errorf("Stand %s nicht in der Karenz: %w", id, ErrNotFound)
	}
	d := got[0]
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	if _, missing, err := s.scanManifest(ctx, tx, d.Manifest); err != nil {
		return Snapshot{}, err
	} else if missing > 0 {
		return Snapshot{}, fmt.Errorf("Stand %s lässt sich nicht zurückholen: %d Chunks fehlen", id, missing)
	}
	if _, err := os.Stat(s.Repo.snapPath(id)); err == nil {
		return Snapshot{}, fmt.Errorf("Stand %s liegt schon unter snapshots/", id)
	}
	// Erst die Datei: Bricht es danach ab, gleicht Prune den Index an.
	if err := os.Rename(s.Repo.deletedPath(id, d.Deleted), s.Repo.snapPath(id)); err != nil {
		return Snapshot{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM deleted WHERE id = ?`, id.String()); err != nil {
		return Snapshot{}, err
	}
	if err := putSnapshotTx(ctx, tx, d.Snapshot); err != nil {
		return Snapshot{}, err
	}
	return d.Snapshot, tx.Commit()
}

// syncSnapshots gleicht den Index an die Dateien unter snapshots/ und
// deleted/ an, etwa nach einem Abbruch zwischen Umbenennen und Index. Ein
// Stand, dessen Datei unter snapshots/ liegt, zählt danach immer als
// genutzt. Es liefert die Zahl der Korrekturen.
func (s *Store) syncSnapshots(ctx context.Context) (int, []backup.ID, error) {
	live, err := s.Repo.ListSnapshots()
	if err != nil {
		return 0, nil, err
	}
	dels, err := s.Repo.listDeleted()
	if err != nil {
		return 0, nil, err
	}
	ixLive, err := querySnapshots(ctx, s.Index.r, "snapshots", "")
	if err != nil {
		return 0, nil, err
	}
	ixDel, err := querySnapshots(ctx, s.Index.r, "deleted", "")
	if err != nil {
		return 0, nil, err
	}
	inLive := map[backup.ID]bool{}
	for _, d := range ixLive {
		inLive[d.ID] = true
	}
	inDel := map[backup.ID]Deleted{}
	for _, d := range ixDel {
		inDel[d.ID] = d
	}
	fileLive := map[backup.ID]bool{}
	for _, id := range live {
		fileLive[id] = true
	}
	fileDel := map[backup.ID]time.Time{}
	for _, f := range dels {
		fileDel[f.ID] = f.At
	}

	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	fixed := 0
	var damaged []backup.ID
	pcs := map[backup.ID]bool{}
	for _, id := range live {
		if inLive[id] {
			continue
		}
		snap, err := s.Repo.ReadSnapshot(id)
		if errors.Is(err, ErrCorrupt) {
			damaged = append(damaged, id)
			continue
		}
		if err != nil {
			// Etwa ohne Schlüssel: Ohne den Stand zu kennen, darf nichts
			// gelöscht werden, was er nutzen könnte.
			return 0, nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM deleted WHERE id = ?`, id.String()); err != nil {
			return 0, nil, err
		}
		if err := putSnapshotTx(ctx, tx, snap); err != nil {
			return 0, nil, err
		}
		pcs[snap.PC] = true
		fixed++
	}
	for _, d := range ixLive {
		at, ok := fileDel[d.ID]
		if fileLive[d.ID] || !ok {
			// Fehlt die Datei ganz, bleibt der Stand stehen und hält seine
			// Chunks; das meldet die Prüfung (B3, Schritt 3).
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM snapshots WHERE id = ?`, d.ID.String()); err != nil {
			return 0, nil, err
		}
		if err := putDeletedTx(ctx, tx, d.Snapshot, at); err != nil {
			return 0, nil, err
		}
		pcs[d.PC] = true
		fixed++
	}
	for _, f := range dels {
		if _, ok := inDel[f.ID]; ok || fileLive[f.ID] || inLive[f.ID] {
			continue
		}
		snap, err := s.Repo.readSnapshotFile(s.Repo.deletedPath(f.ID, f.At), f.ID)
		if errors.Is(err, ErrCorrupt) {
			damaged = append(damaged, f.ID)
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		if err := putDeletedTx(ctx, tx, snap, f.At); err != nil {
			return 0, nil, err
		}
		fixed++
	}
	for id := range inDel {
		if _, ok := fileDel[id]; ok || fileLive[id] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM deleted WHERE id = ?`, id.String()); err != nil {
			return 0, nil, err
		}
		fixed++
	}
	for pc := range pcs {
		if err := s.recomputeRefs(ctx, tx, pc); err != nil {
			return 0, nil, err
		}
	}
	return fixed, damaged, tx.Commit()
}

// PruneOptions steuern Prune.
type PruneOptions struct {
	Now         time.Time
	Grace       time.Duration // Karenz, 0 heißt DefaultGrace
	RepackBelow float64       // 0 heißt DefaultRepackBelow, negativ schaltet Umpacken ab
}

// PruneReport sagt, was Prune getan hat.
type PruneReport struct {
	Synced        int         // Korrekturen zwischen Dateien und Index
	Purged        []backup.ID // Stände nach der Karenz endgültig gelöscht
	RepackedPacks int         // umgepackte Packs
	RepackedBytes int64       // dabei neu geschrieben
	Condemned     int         // neu vorgemerkte Packs
	Released      int         // wieder genutzt, nicht mehr vorgemerkt
	DeletedPacks  int
	Freed         int64
	Damaged       []backup.ID // Packs oder Stände, die sich nicht lesen ließen
	Pending       Pending
	// PendingExpired zählt Chunks von Läufen, die seit PendingMaxAge nicht
	// abgeschlossen wurden und deshalb nicht mehr als genutzt gelten.
	PendingExpired int64
}

// Pending ist, was in der Karenz wartet.
type Pending struct {
	Packs     int
	Bytes     int64
	Snapshots int
}

// PendingDeletion liefert, was in der Karenz wartet.
func (s *Store) PendingDeletion(ctx context.Context) (Pending, error) {
	var p Pending
	if err := s.Index.r.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(p.size), 0) FROM condemned c JOIN packs p ON p.id = c.pack`).
		Scan(&p.Packs, &p.Bytes); err != nil {
		return p, err
	}
	err := s.Index.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM deleted`).Scan(&p.Snapshots)
	return p, err
}

// liveExpr ist wahr für einen Blob, den ein Stand oder ein noch nicht
// abgeschlossener Lauf nutzt.
const liveExpr = `(EXISTS (SELECT 1 FROM refs r WHERE r.hash = b.hash) OR EXISTS (SELECT 1 FROM pending q WHERE q.hash = b.hash))`

// Prune räumt auf: Index angleichen, Stände nach der Karenz löschen,
// umpacken, Packs vormerken und nach der Karenz löschen.
func (s *Store) Prune(ctx context.Context, opt PruneOptions) (PruneReport, error) {
	var rep PruneReport
	if opt.Grace == 0 {
		opt.Grace = DefaultGrace
	}
	if opt.RepackBelow == 0 {
		opt.RepackBelow = DefaultRepackBelow
	}
	cutoff := opt.Now.Add(-opt.Grace).UnixMilli()

	n, damaged, err := s.syncSnapshots(ctx)
	if err != nil {
		return rep, fmt.Errorf("Index angleichen: %w", err)
	}
	rep.Synced, rep.Damaged = n, damaged
	if rep.PendingExpired, err = s.Index.expirePending(ctx, opt.Now.Add(-PendingMaxAge)); err != nil {
		return rep, fmt.Errorf("alte Uploads freigeben: %w", err)
	}

	if rep.Purged, err = s.purgeDeleted(ctx, cutoff); err != nil {
		return rep, fmt.Errorf("Stände nach der Karenz löschen: %w", err)
	}
	if opt.RepackBelow > 0 {
		if err := s.repack(ctx, opt.RepackBelow, &rep); err != nil {
			return rep, fmt.Errorf("Umpacken: %w", err)
		}
	}
	if err := s.condemn(ctx, opt.Now, &rep); err != nil {
		return rep, fmt.Errorf("Packs vormerken: %w", err)
	}
	if err := s.deleteCondemned(ctx, cutoff, &rep); err != nil {
		return rep, fmt.Errorf("Packs löschen: %w", err)
	}
	slices.SortFunc(rep.Damaged, func(a, b backup.ID) int { return slices.Compare(a[:], b[:]) })
	rep.Pending, err = s.PendingDeletion(ctx)
	return rep, err
}

func (s *Store) purgeDeleted(ctx context.Context, cutoff int64) ([]backup.ID, error) {
	old, err := querySnapshots(ctx, s.Index.r, "deleted", "WHERE deleted <= ?", cutoff)
	if err != nil || len(old) == 0 {
		return nil, err
	}
	// Erst die Dateien: Fehlt danach nur der Index-Eintrag, räumt ihn das
	// nächste Angleichen weg.
	var ids []backup.ID
	for _, d := range old {
		if err := os.Remove(s.Repo.deletedPath(d.ID, d.Deleted)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ids, err
		}
		ids = append(ids, d.ID)
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, id := range ids {
		for _, q := range []string{`DELETE FROM deleted WHERE id = ?`, `DELETE FROM damaged WHERE snapshot = ?`} {
			if _, err := tx.ExecContext(ctx, q, id.String()); err != nil {
				return nil, err
			}
		}
	}
	return ids, tx.Commit()
}

// liveBytes liefert je Pack die Länge seiner genutzten Datensätze; ein Pack
// ohne genutzten Chunk fehlt. Es geht blobs in der Reihenfolge der Hashes
// durch, in der auch refs und pending liegen. Je Pack zusammengefasst
// spränge SQLite für jeden Chunk an eine andere Stelle; bei 8 Millionen
// dauert das viele Minuten.
func liveBytes(ctx context.Context, q querier) (map[backup.ID]int64, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.pack, b.length FROM blobs b NOT INDEXED WHERE `+liveExpr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[backup.ID]int64{}
	for rows.Next() {
		var pack string
		var n int64
		if err := rows.Scan(&pack, &n); err != nil {
			return nil, err
		}
		id, err := backup.ParseID(pack)
		if err != nil {
			return nil, err
		}
		out[id] += n
	}
	return out, rows.Err()
}

// repack kopiert die genutzten Chunks kaum genutzter Packs in neue Packs.
// Nur die genutzten Einträge zeigen danach auf die Kopie; ungenutzte
// behalten den alten Pack, damit Rückgängig sie bis zum Ende der Karenz
// findet. Der alte Pack ist danach ungenutzt und wird vorgemerkt.
func (s *Store) repack(ctx context.Context, below float64, rep *PruneReport) error {
	live, err := liveBytes(ctx, s.Index.r)
	if err != nil {
		return err
	}
	rows, err := s.Index.r.QueryContext(ctx, `SELECT p.id, p.size, p.encrypted, p.blobs FROM packs p
		WHERE NOT EXISTS (SELECT 1 FROM condemned c WHERE c.pack = p.id) ORDER BY p.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var cand []backup.ID
	for rows.Next() {
		var id string
		var size int64
		var enc bool
		var n int
		if err := rows.Scan(&id, &size, &enc, &n); err != nil {
			return err
		}
		pid, err := backup.ParseID(id)
		if err != nil {
			return err
		}
		// Kopf, Verzeichnis und Fuß zählen nicht: Ein kleiner, ganz
		// genutzter Pack würde sonst bei jedem Lauf neu umgepackt.
		records := size - packOverhead(n, enc)
		if l := live[pid]; l > 0 && float64(l) < below*float64(records) {
			cand = append(cand, pid)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	if len(cand) == 0 {
		return nil
	}

	var pw *PackWriter
	from := map[backup.Hash]backup.ID{}
	flush := func() error {
		if pw == nil {
			return nil
		}
		info, err := pw.Finish()
		pw = nil
		if err != nil {
			return err
		}
		if err := s.Index.movePack(ctx, info, from); err != nil {
			return err
		}
		rep.RepackedBytes += info.Size
		clear(from)
		return nil
	}
	defer func() {
		if pw != nil {
			pw.Abort()
		}
	}()
	for _, old := range cand {
		if err := ctx.Err(); err != nil {
			return err
		}
		blobs, err := s.Index.liveBlobs(ctx, old)
		if err != nil {
			return err
		}
		// Erst alles lesen: Ist der alte Pack beschädigt, bleibt er, wie er
		// ist, und die Prüfung meldet ihn.
		raws := make([][]byte, len(blobs))
		bad := false
		for i, b := range blobs {
			if raws[i], err = s.Repo.ReadBlob(b); err != nil {
				if !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrHashMismatch) {
					return err
				}
				bad = true
				break
			}
		}
		if bad {
			rep.Damaged = append(rep.Damaged, old)
			continue
		}
		for i, b := range blobs {
			if pw != nil && (pw.Size() >= TargetPackSize || pw.Len() >= maxBlobs) {
				if err := flush(); err != nil {
					return err
				}
			}
			if pw == nil {
				if pw, err = s.Repo.NewPack(); err != nil {
					return err
				}
			}
			if _, err := pw.Add(b.Type, b.Hash, raws[i]); err != nil {
				return err
			}
			from[b.Hash] = old
		}
		rep.RepackedPacks++
	}
	return flush()
}

// liveBlobs liefert die genutzten Blobs eines Packs in Pack-Reihenfolge.
func (x *Index) liveBlobs(ctx context.Context, pack backup.ID) ([]Blob, error) {
	rows, err := x.r.QueryContext(ctx, `SELECT b.hash, b.type, b.idx, b.offset, b.length, b.raw_size FROM blobs b
		WHERE b.pack = ? AND `+liveExpr+` ORDER BY b.idx`, pack.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Blob
	for rows.Next() {
		var b Blob
		var h []byte
		if err := rows.Scan(&h, &b.Type, &b.Index, &b.Offset, &b.Length, &b.RawSize); err != nil {
			return nil, err
		}
		if len(h) != len(b.Hash) {
			return nil, errors.New("Hash im Index beschädigt")
		}
		b.Hash = backup.Hash(h)
		b.Pack = pack
		out = append(out, b)
	}
	return out, rows.Err()
}

// movePack trägt einen umgepackten Pack ein und lenkt die Einträge seiner
// Blobs von den alten Packs auf ihn um. Zeigt ein Eintrag inzwischen
// woandershin, bleibt er; die Kopie ist dann ungenutzt.
func (x *Index) movePack(ctx context.Context, info PackInfo, from map[backup.Hash]backup.ID) error {
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO packs(id, size, encrypted, blobs) VALUES(?,?,?,?)`,
		info.ID.String(), info.Size, info.Encrypted, len(info.Blobs)); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `UPDATE blobs SET pack = ?, idx = ?, offset = ?, length = ? WHERE hash = ? AND pack = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, b := range info.Blobs {
		old, ok := from[b.Hash]
		if !ok {
			continue
		}
		if _, err := stmt.ExecContext(ctx, info.ID.String(), b.Index, b.Offset, b.Length, b.Hash[:], old.String()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// condemn merkt ungenutzte Packs vor und gibt wieder genutzte frei. Was
// genutzt ist, stellt es in derselben Transaktion fest.
func (s *Store) condemn(ctx context.Context, now time.Time, rep *PruneReport) error {
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	live, err := liveBytes(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.id, EXISTS (SELECT 1 FROM condemned c WHERE c.pack = p.id) FROM packs p`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var condemned, released []string
	for rows.Next() {
		var id string
		var marked bool
		if err := rows.Scan(&id, &marked); err != nil {
			return err
		}
		pid, err := backup.ParseID(id)
		if err != nil {
			return err
		}
		switch _, used := live[pid]; {
		case used && marked:
			released = append(released, id)
		case !used && !marked:
			condemned = append(condemned, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, id := range released {
		if _, err := tx.ExecContext(ctx, `DELETE FROM condemned WHERE pack = ?`, id); err != nil {
			return err
		}
	}
	for _, id := range condemned {
		if _, err := tx.ExecContext(ctx, `INSERT INTO condemned(pack, since) VALUES(?, ?)`, id, now.UnixMilli()); err != nil {
			return err
		}
	}
	rep.Released, rep.Condemned = len(released), len(condemned)
	return tx.Commit()
}

// deleteCondemned löscht vorgemerkte Packs nach der Karenz, wenn sie dann
// noch ungenutzt sind: erst den Index, dann die Datei. Bleibt eine Datei
// übrig, trägt Reconcile sie ein, und sie wird erneut vorgemerkt.
func (s *Store) deleteCondemned(ctx context.Context, cutoff int64, rep *PruneReport) error {
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT c.pack, p.size FROM condemned c JOIN packs p ON p.id = c.pack
		WHERE c.since <= ? AND NOT EXISTS (SELECT 1 FROM blobs b WHERE b.pack = c.pack AND `+liveExpr+`)
		ORDER BY c.pack`, cutoff)
	if err != nil {
		return err
	}
	type victim struct {
		id   backup.ID
		size int64
	}
	var vs []victim
	for rows.Next() {
		var id string
		var v victim
		if err := rows.Scan(&id, &v.size); err != nil {
			rows.Close()
			return err
		}
		if v.id, err = backup.ParseID(id); err != nil {
			rows.Close()
			return err
		}
		vs = append(vs, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range vs {
		for _, q := range []string{`DELETE FROM blobs WHERE pack = ?`, `DELETE FROM condemned WHERE pack = ?`, `DELETE FROM checked WHERE pack = ?`, `DELETE FROM packs WHERE id = ?`} {
			if _, err := tx.ExecContext(ctx, q, v.id.String()); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, v := range vs {
		if err := os.Remove(s.Repo.packPath(v.id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		rep.DeletedPacks++
		rep.Freed += v.size
	}
	return nil
}
