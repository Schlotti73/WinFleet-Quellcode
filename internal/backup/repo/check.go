package repo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Prüfung (S11): Stichprobe der Packs und Struktur der Stände.
//
// Ein beschädigter Chunk kommt aus dem Index. Der nächste Lauf eines PCs,
// der die Datei noch hat, lädt ihn neu hoch, denn Has meldet ihn als
// fehlend. Stände, die ihn nutzen, gelten als beschädigt, bis er wieder im
// Index steht; derselbe Inhalt hat denselben Hash, damit sind auch ältere
// Stände wieder lesbar.
//
// Prüfzeitpunkte und Befunde stehen nur im Index. Nach einem Neuaufbau
// gelten alle Packs als ungeprüft und kommen zuerst an die Reihe; ein
// beschädigter Chunk steht dann wieder im Index, bis die Stichprobe seinen
// Pack erneut liest.

// DefaultSample ist der Anteil der Packs je Stichprobe (S11: 5 % je Woche,
// jeder Pack etwa alle 5 Monate).
const DefaultSample = 0.05

// DamagedSnapshot ist ein Stand mit fehlenden oder beschädigten Chunks.
type DamagedSnapshot struct {
	ID      backup.ID
	PC      backup.ID
	Missing int       // Chunks, die weder lesbar noch neu hochgeladen sind
	Found   time.Time // erster Befund
}

// CheckReport sagt, was eine Prüfung gefunden hat.
type CheckReport struct {
	Packs        int   // gelesene Packs
	Bytes        int64 // gelesene Bytes
	Blobs        int   // geprüfte Chunks
	Snapshots    int   // geprüfte Stände (Struktur)
	BadBlobs     int   // neu aus dem Index genommen
	BadPacks     []backup.ID
	MissingPacks []backup.ID // im Index, Datei fehlt
	Reconciled   []backup.ID // Datei da, im Index nachgetragen
	BadFiles     []backup.ID // Datei eines Stands oder sein Manifest unlesbar
	Damaged      []DamagedSnapshot
}

// OK meldet, ob nichts gefunden wurde.
func (r CheckReport) OK() bool {
	return r.BadBlobs == 0 && len(r.BadPacks) == 0 && len(r.MissingPacks) == 0 && len(r.BadFiles) == 0 && len(r.Damaged) == 0
}

const (
	metaSample    = "check.sample"
	metaStructure = "check.structure"
)

// LastChecks liefert die Zeitpunkte der letzten Stichprobe und der letzten
// Strukturprüfung, null wenn es keine gab.
func (s *Store) LastChecks(ctx context.Context) (sample, structure time.Time, err error) {
	get := func(key string) (time.Time, error) {
		var v string
		err := s.Index.r.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, nil
		}
		if err != nil {
			return time.Time{}, err
		}
		return time.Parse(time.RFC3339, v)
	}
	if sample, err = get(metaSample); err != nil {
		return
	}
	structure, err = get(metaStructure)
	return
}

func setMetaTx(ctx context.Context, tx *sql.Tx, key string, t time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)`, key, t.UTC().Format(time.RFC3339))
	return err
}

// CheckSample liest den Anteil fraction aller Packs vollständig,
// ungeprüfte zuerst, dann die am längsten nicht geprüften.
func (s *Store) CheckSample(ctx context.Context, now time.Time, fraction float64) (CheckReport, error) {
	var total int
	if err := s.Index.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM packs`).Scan(&total); err != nil {
		return CheckReport{}, err
	}
	n := int(math.Ceil(fraction * float64(total)))
	rows, err := s.Index.r.QueryContext(ctx, `SELECT p.id FROM packs p LEFT JOIN checked c ON c.pack = p.id
		ORDER BY COALESCE(c.at, 0), p.id LIMIT ?`, n)
	if err != nil {
		return CheckReport{}, err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return CheckReport{}, err
	}
	rep, err := s.CheckPacks(ctx, ids, now)
	if err != nil {
		return rep, err
	}
	return rep, s.setMeta(ctx, metaSample, now)
}

// CheckAll liest alle Packs.
func (s *Store) CheckAll(ctx context.Context, now time.Time) (CheckReport, error) {
	rows, err := s.Index.r.QueryContext(ctx, `SELECT id FROM packs ORDER BY id`)
	if err != nil {
		return CheckReport{}, err
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return CheckReport{}, err
	}
	rep, err := s.CheckPacks(ctx, ids, now)
	if err != nil {
		return rep, err
	}
	return rep, s.setMeta(ctx, metaSample, now)
}

func (s *Store) setMeta(ctx context.Context, key string, t time.Time) error {
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setMetaTx(ctx, tx, key, t); err != nil {
		return err
	}
	return tx.Commit()
}

func scanIDs(rows *sql.Rows) ([]backup.ID, error) {
	defer rows.Close()
	var out []backup.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		id, err := backup.ParseID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

type blobKey struct {
	hash   backup.Hash
	offset int64
}

// verifyPack liest jeden Datensatz eines Packs und liefert die lesbaren.
// Fehlt die Datei, ist missing gesetzt. Ein Fehler kommt nur, wenn das
// Lesen selbst scheitert, etwa ohne Schlüssel.
func (r *Repo) verifyPack(id backup.ID) (good map[blobKey]bool, size int64, missing bool, err error) {
	good = map[blobKey]bool{}
	info, err := r.ScanPack(id)
	switch {
	case errors.Is(err, ErrNotFound):
		return good, 0, true, nil
	case errors.Is(err, ErrCorrupt):
		// Verzeichnis kaputt: lesbar ist, was bis zur Bruchstelle kommt.
		info, err = r.scanRecords(id)
		if errors.Is(err, ErrCorrupt) {
			return good, 0, false, nil
		}
		if err != nil {
			return nil, 0, false, err
		}
		for _, b := range info.Blobs {
			good[blobKey{b.Hash, b.Offset}] = true
		}
		return good, info.Size, false, nil
	case err != nil:
		return nil, 0, false, err
	}
	for _, b := range info.Blobs {
		_, err := r.ReadBlob(b)
		if errors.Is(err, ErrCorrupt) || errors.Is(err, ErrHashMismatch) {
			continue
		}
		if err != nil {
			return nil, 0, false, err
		}
		good[blobKey{b.Hash, b.Offset}] = true
	}
	return good, info.Size, false, nil
}

// CheckPacks liest die genannten Packs vollständig. Einträge des Index, die
// auf einen unlesbaren Datensatz zeigen, kommen heraus, und die Stände, die
// sie nutzen, werden als beschädigt vermerkt.
func (s *Store) CheckPacks(ctx context.Context, ids []backup.ID, now time.Time) (CheckReport, error) {
	var rep CheckReport
	bad := map[backup.Hash]bool{}
	var badRows []Blob
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		good, size, missing, err := s.Repo.verifyPack(id)
		if err != nil {
			return rep, fmt.Errorf("Pack %s: %w", id, err)
		}
		rows, err := s.Index.packBlobs(ctx, id)
		if err != nil {
			return rep, err
		}
		rep.Packs++
		rep.Bytes += size
		rep.Blobs += len(rows)
		packBad := false
		for _, b := range rows {
			if !good[blobKey{b.Hash, b.Offset}] {
				badRows = append(badRows, b)
				bad[b.Hash] = true
				packBad = true
			}
		}
		if missing {
			rep.MissingPacks = append(rep.MissingPacks, id)
		} else if packBad {
			rep.BadPacks = append(rep.BadPacks, id)
		}
	}
	affected, err := s.snapshotsUsing(ctx, bad)
	if err != nil {
		return rep, err
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	for _, b := range badRows {
		res, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE hash = ? AND pack = ? AND offset = ?`, b.Hash[:], b.Pack.String(), b.Offset)
		if err != nil {
			return rep, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			rep.BadBlobs++
		}
	}
	if err := markDamagedTx(ctx, tx, affected, now); err != nil {
		return rep, err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO checked(pack, at) VALUES(?, ?)`, id.String(), now.UnixMilli()); err != nil {
			return rep, err
		}
	}
	if err := tx.Commit(); err != nil {
		return rep, err
	}
	rep.Damaged, err = s.DamagedSnapshots(ctx)
	return rep, err
}

func markDamagedTx(ctx context.Context, tx *sql.Tx, affected map[backup.ID][]backup.Hash, now time.Time) error {
	for snap, hs := range affected {
		for _, h := range hs {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO damaged(snapshot, hash, found) VALUES(?, ?, ?)`,
				snap.String(), h[:], now.UnixMilli()); err != nil {
				return err
			}
		}
	}
	return nil
}

// packBlobs liefert die Einträge des Index, die auf einen Pack zeigen.
func (x *Index) packBlobs(ctx context.Context, pack backup.ID) ([]Blob, error) {
	rows, err := x.r.QueryContext(ctx, `SELECT hash, type, idx, offset, length, raw_size FROM blobs WHERE pack = ? ORDER BY idx`, pack.String())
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

// snapshotsUsing findet die Stände, die einen der Chunks nutzen. Es liest
// nur die Manifeste der PCs, die laut refs betroffen sind. Ist ein Chunk
// des Manifests selbst betroffen, zählt der ganze Stand.
func (s *Store) snapshotsUsing(ctx context.Context, bad map[backup.Hash]bool) (map[backup.ID][]backup.Hash, error) {
	out := map[backup.ID][]backup.Hash{}
	if len(bad) == 0 {
		return out, nil
	}
	pcs := map[string]bool{}
	for h := range bad {
		rows, err := s.Index.r.QueryContext(ctx, `SELECT pc FROM refs WHERE hash = ?`, h[:])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var pc string
			if err := rows.Scan(&pc); err != nil {
				rows.Close()
				return nil, err
			}
			pcs[pc] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for pc := range pcs {
		snaps, err := querySnapshots(ctx, s.Index.r, "snapshots", "WHERE pc = ?", pc)
		if err != nil {
			return nil, err
		}
		for _, sn := range snaps {
			var hit []backup.Hash
			for _, h := range sn.Manifest {
				if bad[h] {
					hit = append(hit, h)
				}
			}
			if len(hit) == 0 {
				_, err := eachChunk(ctx, s, sn.Manifest, func(h backup.Hash) {
					if bad[h] {
						hit = append(hit, h)
					}
				})
				if err != nil {
					return nil, fmt.Errorf("Stand %s: %w", sn.ID, err)
				}
			}
			if len(hit) > 0 {
				out[sn.ID] = hit
			}
		}
	}
	return out, nil
}

// CheckStructure prüft jeden Stand ohne die Daten zu lesen: Datei des Stands
// lesbar, Manifest vollständig, jeder Chunk im Index und seine Pack-Datei
// vorhanden (S11). Fehlt eine Pack-Datei, kommen ihre Einträge aus dem
// Index; Pack-Dateien ohne Eintrag werden nachgetragen oder, wenn sie
// unlesbar sind, gemeldet.
func (s *Store) CheckStructure(ctx context.Context, now time.Time) (CheckReport, error) {
	var rep CheckReport
	added, err := s.Reconcile(ctx)
	if err != nil {
		return rep, err
	}
	rep.Reconciled = added
	onDisk, err := s.Repo.ListPacks()
	if err != nil {
		return rep, err
	}
	have := map[backup.ID]bool{}
	for _, id := range onDisk {
		have[id] = true
	}
	rows, err := s.Index.r.QueryContext(ctx, `SELECT id FROM packs ORDER BY id`)
	if err != nil {
		return rep, err
	}
	indexed, err := scanIDs(rows)
	if err != nil {
		return rep, err
	}
	var gone []backup.ID
	for _, id := range indexed {
		if !have[id] {
			gone = append(gone, id)
		}
		delete(have, id)
	}
	// Was Reconcile nicht nachtragen konnte, ist unlesbar.
	for _, id := range onDisk {
		if have[id] {
			rep.BadPacks = append(rep.BadPacks, id)
		}
	}
	if len(gone) > 0 {
		// Wie eine Stichprobe, die nichts lesen konnte.
		r, err := s.CheckPacks(ctx, gone, now)
		if err != nil {
			return rep, err
		}
		rep.MissingPacks, rep.BadBlobs = r.MissingPacks, r.BadBlobs
	}

	snaps, err := querySnapshots(ctx, s.Index.r, "snapshots", "")
	if err != nil {
		return rep, err
	}
	res := make([]structResult, len(snaps))
	byPC := map[backup.ID][]int{}
	var order []backup.ID
	for i, sn := range snaps {
		if byPC[sn.PC] == nil {
			order = append(order, sn.PC)
		}
		byPC[sn.PC] = append(byPC[sn.PC], i)
	}
	for _, pc := range order {
		if err := s.checkStructurePC(ctx, snaps, byPC[pc], res); err != nil {
			return rep, err
		}
		rep.Snapshots += len(byPC[pc])
	}
	affected := map[backup.ID][]backup.Hash{}
	for i, r := range res {
		if r.badFile || r.badManifest {
			rep.BadFiles = append(rep.BadFiles, snaps[i].ID)
		}
		if len(r.missing) > 0 {
			affected[snaps[i].ID] = r.missing
		}
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	if err := markDamagedTx(ctx, tx, affected, now); err != nil {
		return rep, err
	}
	if err := setMetaTx(ctx, tx, metaStructure, now); err != nil {
		return rep, err
	}
	if err := tx.Commit(); err != nil {
		return rep, err
	}
	rep.Damaged, err = s.DamagedSnapshots(ctx)
	return rep, err
}

// structResult ist der Befund der Strukturprüfung für einen Stand.
type structResult struct {
	badFile, badManifest bool
	missing              []backup.Hash // jeder einmal
}

// checkStructurePC prüft die Stände snaps[idx] eines PCs. Sie nennen fast
// dieselben Chunks; jeden schlägt es nur einmal nach.
func (s *Store) checkStructurePC(ctx context.Context, snaps []Deleted, idx []int, res []structResult) error {
	has, err := s.Index.presence(ctx)
	if err != nil {
		return err
	}
	defer has.close()
	gone := map[int]map[backup.Hash]bool{} // je Stand schon gemeldet
	var qerr error
	check := func(i int, hs []backup.Hash) {
		for _, h := range hs {
			if qerr != nil {
				return
			}
			var ok bool
			if ok, qerr = has.ok(ctx, h); qerr != nil || ok || gone[i][h] {
				continue
			}
			if gone[i] == nil {
				gone[i] = map[backup.Hash]bool{}
			}
			gone[i][h] = true
			res[i].missing = append(res[i].missing, h)
		}
	}
	var read []int
	var mans [][]backup.Hash
	for _, i := range idx {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := s.Repo.ReadSnapshot(snaps[i].ID); err != nil {
			if !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrNotFound) {
				return err
			}
			res[i].badFile = true
		}
		if check(i, snaps[i].Manifest); qerr != nil {
			return qerr
		}
		if len(res[i].missing) == 0 {
			read, mans = append(read, i), append(mans, snaps[i].Manifest)
		}
	}
	return s.eachManifest(ctx, mans, func(k int, hs []backup.Hash) { check(read[k], hs) }, func(k int, _ manifest.Header, err error) error {
		if qerr != nil {
			return qerr
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrHashMismatch) && !errors.Is(err, ErrNotFound) && !errors.Is(err, manifest.ErrFormat) {
			return err
		}
		res[read[k]].badManifest = true
		return nil
	})
}

// DamagedSnapshots liefert die Stände, denen noch Chunks fehlen. Ist ein
// Chunk wieder hochgeladen, zählt er nicht mehr.
func (s *Store) DamagedSnapshots(ctx context.Context) ([]DamagedSnapshot, error) {
	rows, err := s.Index.r.QueryContext(ctx, `
		SELECT d.snapshot, sn.pc, COUNT(*), MIN(d.found) FROM damaged d JOIN snapshots sn ON sn.id = d.snapshot
		WHERE NOT EXISTS (SELECT 1 FROM blobs b WHERE b.hash = d.hash)
		GROUP BY d.snapshot ORDER BY MIN(d.found), d.snapshot`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DamagedSnapshot
	for rows.Next() {
		var d DamagedSnapshot
		var id, pc string
		var found int64
		if err := rows.Scan(&id, &pc, &d.Missing, &found); err != nil {
			return nil, err
		}
		if d.ID, err = backup.ParseID(id); err != nil {
			return nil, err
		}
		if d.PC, err = backup.ParseID(pc); err != nil {
			return nil, err
		}
		d.Found = time.UnixMilli(found).UTC()
		out = append(out, d)
	}
	return out, rows.Err()
}
