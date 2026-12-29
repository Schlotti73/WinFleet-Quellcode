package repo

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Index ist backup.db (S12): wo jeder Chunk liegt, welche Stände es gibt und
// welcher PC welche Chunks nutzt. Er liegt auf dem Systemdatenträger des
// Servers, nicht auf F:, und lässt sich jederzeit aus den Packs und Ständen
// neu aufbauen (Store.Rebuild). Deshalb gehört er nicht in die .wfbak (I2)
// und braucht keine Migrationen: Bei einer neuen Version wird er neu gebaut.
type Index struct {
	w *sql.DB // genau eine Verbindung, alle Schreibzugriffe
	r *sql.DB

	path string
}

const indexVersion = 4

const indexSchema = `
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE packs(
	id TEXT PRIMARY KEY,
	size INTEGER NOT NULL,
	encrypted INTEGER NOT NULL,
	blobs INTEGER NOT NULL
);
CREATE TABLE blobs(
	hash BLOB PRIMARY KEY,
	type INTEGER NOT NULL,
	pack TEXT NOT NULL REFERENCES packs(id),
	idx INTEGER NOT NULL,
	offset INTEGER NOT NULL,
	length INTEGER NOT NULL,
	raw_size INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX blobs_pack ON blobs(pack);
CREATE TABLE snapshots(
	id TEXT PRIMARY KEY,
	pc TEXT NOT NULL,
	created INTEGER NOT NULL,
	revision INTEGER NOT NULL,
	files INTEGER NOT NULL,
	size INTEGER NOT NULL,
	manifest BLOB NOT NULL
);
CREATE INDEX snapshots_pc ON snapshots(pc, created);
-- refs: welche PCs einen Chunk nutzen, aus den Manifesten aller Stände.
-- Grundlage für den Abgleich nur gegen eigene Chunks (I12) und für die
-- Ersparnis je PC.
CREATE TABLE refs(
	hash BLOB NOT NULL,
	pc TEXT NOT NULL,
	PRIMARY KEY(hash, pc)
) WITHOUT ROWID;
CREATE INDEX refs_pc ON refs(pc);
-- pending: Chunks, die ein PC in einem noch nicht abgeschlossenen Lauf
-- hochgeladen oder (schon vorhanden) gemeldet hat, seit since. Sie zählen
-- wie refs als genutzt, damit das Aufräumen die Packs einer ersten
-- Sicherung über mehrere Fenster nicht löscht, und als eigen für den
-- Abgleich (I12), damit ein abgebrochener Lauf nur den Rest lädt (I23).
-- Abschluss eines Stands leert sie für den PC, das Aufräumen nach
-- PendingMaxAge. Ein Neuaufbau verliert sie; das kostet nur erneutes
-- Hochladen.
CREATE TABLE pending(
	hash BLOB NOT NULL,
	pc TEXT NOT NULL,
	since INTEGER NOT NULL,
	PRIMARY KEY(hash, pc)
) WITHOUT ROWID;
CREATE INDEX pending_pc ON pending(pc, since);
-- deleted: Stände in der Karenz, Datei unter deleted/. Sie zählen nicht
-- in refs; Rückgängig trägt sie wieder ein.
CREATE TABLE deleted(
	id TEXT PRIMARY KEY,
	pc TEXT NOT NULL,
	created INTEGER NOT NULL,
	revision INTEGER NOT NULL,
	files INTEGER NOT NULL,
	size INTEGER NOT NULL,
	manifest BLOB NOT NULL,
	deleted INTEGER NOT NULL
);
-- condemned: Packs ohne genutzten Chunk, vorgemerkt seit since. Gelöscht
-- wird erst nach der Karenz und nur, wenn sie dann noch ungenutzt sind.
-- Ging der Index verloren, merkt das nächste Aufräumen sie neu vor; die
-- Karenz beginnt dann von vorn.
CREATE TABLE condemned(
	pack TEXT PRIMARY KEY REFERENCES packs(id),
	since INTEGER NOT NULL
);
-- checked: wann die Stichprobe einen Pack zuletzt ganz gelesen hat (S11).
CREATE TABLE checked(
	pack TEXT PRIMARY KEY,
	at INTEGER NOT NULL
);
-- damaged: Chunks eines Stands, die die Prüfung unlesbar oder fehlend fand.
-- Ein Stand gilt als beschädigt, solange einer davon nicht im Index steht.
CREATE TABLE damaged(
	snapshot TEXT NOT NULL,
	hash BLOB NOT NULL,
	found INTEGER NOT NULL,
	PRIMARY KEY(snapshot, hash)
) WITHOUT ROWID;
`

// ErrIndexMismatch heißt: Der Index gehört zu einem anderen Repository
// oder einer anderen Version und muss neu aufgebaut werden.
var ErrIndexMismatch = errors.New("Index passt nicht zum Repository, neu aufbauen")

// writeCacheKiB ist der Zwischenspeicher der Schreibverbindung. Die Hashes
// verteilen sich über den ganzen Index; mit den 2 MB der Vorgabe liest SQLite
// ab einigen hunderttausend Chunks für fast jeden Eintrag nach. Belegt wird
// nur, was gebraucht wird, und nur solange der Index offen ist.
const writeCacheKiB = 128 << 10

// readCacheKiB ist der Zwischenspeicher jeder der readConns
// Leseverbindungen. Er fasst die inneren Seiten der Bäume auch bei 8
// Millionen Chunks; dann kostet ein Nachschlag eine gelesene Seite statt vier.
const (
	readCacheKiB = 32 << 10
	readConns    = 4
)

func indexDSN(path string, pragmas ...string) string {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	return "file:" + filepath.ToSlash(path) + "?" + q.Encode()
}

// OpenIndex öffnet backup.db oder legt sie an. Gehört sie zu einem anderen
// Repository, kommt ErrIndexMismatch.
func OpenIndex(ctx context.Context, path string, repoID backup.ID) (*Index, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	w, err := sql.Open("sqlite", indexDSN(path, fmt.Sprintf("cache_size(-%d)", writeCacheKiB)))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetConnMaxIdleTime(0)
	x := &Index{w: w, path: path}
	if err := x.init(ctx, repoID); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", indexDSN(path, fmt.Sprintf("cache_size(-%d)", readCacheKiB)))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(readConns)
	r.SetMaxIdleConns(readConns) // sonst verlieren sie ständig ihren Zwischenspeicher
	x.r = r
	return x, nil
}

func (x *Index) init(ctx context.Context, repoID backup.ID) error {
	var v int
	if err := x.w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v == 0 {
		tx, err := x.w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, indexSchema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('repo', ?)`, repoID.String()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", indexVersion)); err != nil {
			return err
		}
		return tx.Commit()
	}
	if v != indexVersion {
		return fmt.Errorf("%w (Version %d, erwartet %d)", ErrIndexMismatch, v, indexVersion)
	}
	var id string
	if err := x.w.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'repo'`).Scan(&id); err != nil {
		return err
	}
	if id != repoID.String() {
		return fmt.Errorf("%w (Repository %s)", ErrIndexMismatch, id)
	}
	return nil
}

// Close schließt die Verbindungen.
func (x *Index) Close() error {
	var err error
	if x.r != nil {
		err = x.r.Close()
	}
	return errors.Join(err, x.w.Close())
}

// Has meldet, ob ein Chunk gespeichert ist. Chunks in vorgemerkten Packs
// gelten als fehlend: Ein Lauf lädt sie neu hoch, statt sich auf einen Pack
// zu verlassen, den das Aufräumen bald löscht.
func (x *Index) Has(ctx context.Context, h backup.Hash) (bool, error) {
	var one int
	err := x.r.QueryRowContext(ctx, `SELECT 1 FROM blobs b WHERE b.hash = ?
		AND NOT EXISTS (SELECT 1 FROM condemned c WHERE c.pack = b.pack)`, h[:]).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Lookup liefert, wo ein Chunk liegt.
func (x *Index) Lookup(ctx context.Context, h backup.Hash) (Blob, error) {
	var b Blob
	var pack string
	err := x.r.QueryRowContext(ctx, `SELECT type, pack, idx, offset, length, raw_size FROM blobs WHERE hash = ?`, h[:]).
		Scan(&b.Type, &pack, &b.Index, &b.Offset, &b.Length, &b.RawSize)
	if errors.Is(err, sql.ErrNoRows) {
		return Blob{}, fmt.Errorf("Chunk %s: %w", h, ErrNotFound)
	}
	if err != nil {
		return Blob{}, err
	}
	if b.Pack, err = backup.ParseID(pack); err != nil {
		return Blob{}, err
	}
	b.Hash = h
	return b, nil
}

// AddPack trägt einen Pack mit seinen Blobs ein. Steht ein Chunk schon in
// einem anderen Pack (zwei Läufe gleichzeitig), bleibt der erste Eintrag;
// die Kopie räumt das Aufräumen weg. Liegt der erste in einem vorgemerkten
// Pack, zeigt der Eintrag danach auf die neue Kopie.
func (x *Index) AddPack(ctx context.Context, p PackInfo) error {
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := addPackTx(ctx, tx, p); err != nil {
		return err
	}
	return tx.Commit()
}

func addPackTx(ctx context.Context, tx *sql.Tx, p PackInfo) error {
	if err := putPackTx(ctx, tx, p); err != nil {
		return err
	}
	return putBlobsTx(ctx, tx, p.Blobs)
}

func putPackTx(ctx context.Context, tx *sql.Tx, p PackInfo) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO packs(id, size, encrypted, blobs) VALUES(?,?,?,?)`,
		p.ID.String(), p.Size, p.Encrypted, len(p.Blobs))
	return err
}

func putBlobsTx(ctx context.Context, tx *sql.Tx, blobs []Blob) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO blobs(hash, type, pack, idx, offset, length, raw_size) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(hash) DO UPDATE SET type = excluded.type, pack = excluded.pack, idx = excluded.idx,
			offset = excluded.offset, length = excluded.length, raw_size = excluded.raw_size
		WHERE EXISTS (SELECT 1 FROM condemned c WHERE c.pack = blobs.pack)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, b := range blobs {
		if _, err := stmt.ExecContext(ctx, b.Hash[:], b.Type, b.Pack.String(), b.Index, b.Offset, b.Length, b.RawSize); err != nil {
			return err
		}
	}
	return nil
}

func packHashes(hs []backup.Hash) []byte {
	out := make([]byte, 0, len(hs)*len(backup.Hash{}))
	for _, h := range hs {
		out = append(out, h[:]...)
	}
	return out
}

func unpackHashes(b []byte) ([]backup.Hash, error) {
	if len(b)%len(backup.Hash{}) != 0 {
		return nil, errors.New("Liste der Manifest-Chunks beschädigt")
	}
	out := make([]backup.Hash, len(b)/len(backup.Hash{}))
	for i := range out {
		out[i] = backup.Hash(b[i*len(backup.Hash{}):])
	}
	return out, nil
}

func putSnapshotTx(ctx context.Context, tx *sql.Tx, s Snapshot) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO snapshots(id, pc, created, revision, files, size, manifest) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET pc = excluded.pc, created = excluded.created, revision = excluded.revision,
			files = excluded.files, size = excluded.size, manifest = excluded.manifest`,
		s.ID.String(), s.PC.String(), s.Created.UnixMilli(), s.Revision, s.Files, s.Size, packHashes(s.Manifest))
	return err
}

// Snapshots liefert die Stände eines PCs (oder aller, wenn pc null ist),
// ältester zuerst.
func (x *Index) Snapshots(ctx context.Context, pc backup.ID) ([]Snapshot, error) {
	q := `SELECT id, pc, created, revision, files, size, manifest FROM snapshots`
	var args []any
	if !pc.IsZero() {
		q += ` WHERE pc = ?`
		args = append(args, pc.String())
	}
	rows, err := x.r.QueryContext(ctx, q+` ORDER BY created, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Snapshot
	for rows.Next() {
		var s Snapshot
		var id, pcs string
		var created int64
		var man []byte
		if err := rows.Scan(&id, &pcs, &created, &s.Revision, &s.Files, &s.Size, &man); err != nil {
			return nil, err
		}
		if s.ID, err = backup.ParseID(id); err != nil {
			return nil, err
		}
		if s.PC, err = backup.ParseID(pcs); err != nil {
			return nil, err
		}
		s.Created = time.UnixMilli(created).UTC()
		if s.Manifest, err = unpackHashes(man); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (x *Index) reset(ctx context.Context) error {
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"refs", "pending", "snapshots", "deleted", "condemned", "checked", "damaged", "blobs", "packs"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PCStats ist die Ersparnis je PC (Datensicherung-Plan, Abschnitt 8).
type PCStats struct {
	PC        backup.ID
	Snapshots int
	Logical   int64 // Daten in allen Ständen dieses PCs
	Own       int64 // gespeichert, nur von diesem PC genutzt
	Shared    int64 // gespeichert, auch von anderen PCs genutzt
}

// Stats ist die Ersparnis durch Deduplizierung und Kompression.
type Stats struct {
	Snapshots int
	Logical   int64 // Daten in allen Ständen
	Unique    int64 // nach Deduplizierung: Summe der Chunks vor zstd
	Stored    int64 // gespeichert: Summe der Datensätze in den Packs
	PCs       []PCStats
}

// Stats berechnet die Ersparnis aus dem Index, die Chunks in einem
// Durchgang in der Reihenfolge der Hashes. In ihr liegen blobs und refs auf
// der Platte; Abfragen je PC sprängen für jeden Chunk an eine andere Stelle.
func (x *Index) Stats(ctx context.Context) (Stats, error) {
	x.warm(ctx)
	var s Stats
	rows, err := x.r.QueryContext(ctx, `SELECT pc, COUNT(*), SUM(size) FROM snapshots GROUP BY pc ORDER BY pc`)
	if err != nil {
		return Stats{}, err
	}
	defer rows.Close()
	byPC := map[string]int{} // Stelle in s.PCs
	for rows.Next() {
		var p PCStats
		var pc string
		if err := rows.Scan(&pc, &p.Snapshots, &p.Logical); err != nil {
			return Stats{}, err
		}
		if p.PC, err = backup.ParseID(pc); err != nil {
			return Stats{}, err
		}
		byPC[pc] = len(s.PCs)
		s.PCs = append(s.PCs, p)
		s.Snapshots += p.Snapshots
		s.Logical += p.Logical
	}
	if err := rows.Err(); err != nil {
		return Stats{}, err
	}

	// Je Chunk eine Zeile für jeden PC, der ihn nutzt, sonst eine ohne PC.
	chunks, err := x.r.QueryContext(ctx, `SELECT b.hash, b.raw_size, b.length, r.pc
		FROM blobs b NOT INDEXED LEFT JOIN refs r ON r.hash = b.hash ORDER BY b.hash`)
	if err != nil {
		return Stats{}, err
	}
	defer chunks.Close()
	var last []byte
	var size int64  // gespeicherte Größe des laufenden Chunks
	var users []int // PCs, die ihn nutzen; -1 für einen ohne Stand
	add := func() {
		for _, i := range users {
			switch {
			case i < 0:
			case len(users) == 1:
				s.PCs[i].Own += size
			default:
				s.PCs[i].Shared += size
			}
		}
		users = users[:0]
	}
	for chunks.Next() {
		var hash, pc sql.RawBytes
		var raw, length int64
		if err := chunks.Scan(&hash, &raw, &length, &pc); err != nil {
			return Stats{}, err
		}
		if !bytes.Equal(hash, last) {
			add()
			last, size = append(last[:0], hash...), length
			s.Unique += raw
			s.Stored += length
		}
		if pc != nil {
			i, ok := byPC[string(pc)]
			if !ok {
				i = -1
			}
			users = append(users, i)
		}
	}
	add()
	return s, chunks.Err()
}

// DedupFactor ist „Daten in allen Ständen“ geteilt durch „nach
// Deduplizierung“.
func (s Stats) DedupFactor() float64 {
	if s.Unique == 0 {
		return 0
	}
	return float64(s.Logical) / float64(s.Unique)
}

// CompressionSaving ist die Ersparnis von „nach Deduplizierung“ zu
// „gespeichert“, zwischen 0 und 1. Bei kaum komprimierbaren Daten kann sie
// durch die Verwaltungsdaten der Packs leicht negativ sein.
func (s Stats) CompressionSaving() float64 {
	if s.Unique == 0 {
		return 0
	}
	return 1 - float64(s.Stored)/float64(s.Unique)
}

// Counts zählt Packs, davon unverschlüsselte (S13), und Chunks im Index.
func (x *Index) Counts(ctx context.Context) (packs, plain, blobs int, err error) {
	if err = x.r.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(encrypted = 0), 0) FROM packs`).Scan(&packs, &plain); err != nil {
		return
	}
	err = x.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs`).Scan(&blobs)
	return
}
