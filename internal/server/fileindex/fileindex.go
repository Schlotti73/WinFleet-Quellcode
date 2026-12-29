// Package fileindex ist der Index der Dateinamen (I25): backup/files.db mit
// Namen, Größe und Zeit aller Stände, damit Durchsuchen, Fassungen und Suche
// kein Manifest lesen und das Repository nicht öffnen.
//
// Jeder Pfad eines PCs steht einmal in nodes. vers nennt je Pfad seine
// Fassungen mit dem Zeitraum a…b der Stände, für den sie gelten; die Zeit
// des Stands in Millisekunden ist zugleich seine Nummer. Was im neuesten
// Stand gilt, hat b = open. Ein neuer Stand schreibt so nur, was sich
// geändert hat.
//
// Die Datei ist ersetzbar wie backup.db: keine Migrationen, bei anderer
// Version oder anderem Repository beginnt sie leer. Sie ist nie maßgebend;
// was gilt, sagt das Repository (Sync).
package fileindex

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Name ist die Datei im Ordner backup des Datenordners.
const Name = "files.db"

const version = 1

// open steht als Ende einer Fassung, die im neuesten Stand noch gilt.
const open = 1<<47 - 1

const schema = `
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE pcs(id INTEGER PRIMARY KEY, pc TEXT NOT NULL UNIQUE);
-- state: 0 noch nicht eingelesen, 1 eingelesen, 2 Manifest nicht lesbar
CREATE TABLE snaps(
	pc INTEGER NOT NULL,
	seq INTEGER NOT NULL,
	id TEXT NOT NULL UNIQUE,
	revision INTEGER NOT NULL,
	files INTEGER NOT NULL,
	size INTEGER NOT NULL,
	created INTEGER NOT NULL,
	state INTEGER NOT NULL,
	PRIMARY KEY(pc, seq)
) WITHOUT ROWID;
-- dir: war in irgendeinem Stand ein Ordner. low: Name in Kleinbuchstaben.
CREATE TABLE nodes(
	id INTEGER PRIMARY KEY,
	pc INTEGER NOT NULL,
	parent INTEGER NOT NULL,
	dir INTEGER NOT NULL,
	name TEXT NOT NULL,
	low TEXT NOT NULL
);
CREATE UNIQUE INDEX nodes_child ON nodes(pc, parent, name);
CREATE INDEX nodes_search ON nodes(pc, low, parent);
CREATE INDEX nodes_dirs ON nodes(parent) WHERE dir = 1;
-- sum: Kennung des Inhalts aus den Hashes seiner Chunks. target: Ziel einer
-- Verknüpfung, bei Volumes die GUID, bei Hardlinks die Nummer der Datei.
CREATE TABLE vers(
	pc INTEGER NOT NULL,
	node INTEGER NOT NULL,
	a INTEGER NOT NULL,
	b INTEGER NOT NULL,
	kind INTEGER NOT NULL,
	size INTEGER NOT NULL,
	mtime INTEGER NOT NULL,
	sum INTEGER NOT NULL,
	target TEXT NOT NULL,
	PRIMARY KEY(pc, node, a)
) WITHOUT ROWID;
`

// ErrNotIndexed heißt: Dieser Stand steht nicht oder noch nicht im Index.
var ErrNotIndexed = errors.New("Stand noch nicht im Index der Dateinamen")

// ErrInterrupted: Eine Änderung an Ständen hat das Einlesen unterbrochen.
var ErrInterrupted = errors.New("Einlesen unterbrochen")

// Index ist files.db. Je Datei gibt es im Prozess einen Index, den sich alle
// teilen; sicher für gleichzeitige Nutzung.
type Index struct {
	path string
	refs int // unter shared.mu
	w    *sql.DB
	r    *sql.DB

	write sync.Mutex // ein Schreiber zugleich
	imu   sync.Mutex
	stop  context.CancelCauseFunc // bricht das laufende Einlesen ab
}

var shared = struct {
	mu   sync.Mutex
	open map[string]*Index
}{open: map[string]*Index{}}

func dsn(path string, pragmas ...string) string {
	q := url.Values{}
	for _, p := range append([]string{"journal_mode(WAL)", "synchronous(NORMAL)", "secure_delete(1)"}, pragmas...) {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	return "file:" + filepath.ToSlash(path) + "?" + q.Encode()
}

// Path ist der Ort im Datenordner.
func Path(data string) string { return filepath.Join(data, "backup", Name) }

// Exists meldet, ob es den Index schon gibt.
func Exists(data string) bool {
	_, err := os.Stat(Path(data))
	return err == nil
}

// Open öffnet den Index im Datenordner oder legt ihn an. Passt er nicht zum
// Repository oder zur Version oder ist er beschädigt, beginnt er leer.
func Open(ctx context.Context, data string, repoID backup.ID) (*Index, error) {
	path, err := filepath.Abs(Path(data))
	if err != nil {
		return nil, err
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if x := shared.open[path]; x != nil {
		x.refs++
		return x, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	x, err := openFile(ctx, path, repoID)
	if errors.Is(err, errReplace) {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		x, err = openFile(ctx, path, repoID)
	}
	if err != nil {
		return nil, fmt.Errorf("Index der Dateinamen: %w", err)
	}
	x.refs = 1
	shared.open[path] = x
	return x, nil
}

var errReplace = errors.New("Index ersetzen")

func openFile(ctx context.Context, path string, repoID backup.ID) (*Index, error) {
	// Ein anderer Prozess, etwa ein Befehl, kann gerade schreiben; das
	// Einlesen eines Stands dauert bis etwa eine Minute.
	w, err := sql.Open("sqlite", dsn(path, "busy_timeout(90000)", "cache_size(-65536)", "journal_size_limit(0)"))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	if err := setup(ctx, w, repoID); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path, "busy_timeout(5000)", "query_only(1)", "cache_size(-16384)"))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(6)
	return &Index{path: path, w: w, r: r}, nil
}

func setup(ctx context.Context, w *sql.DB, repoID backup.ID) error {
	var v int
	if err := w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		if ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("%w: %v", errReplace, err) // keine Datenbank
	}
	if v == 0 {
		tx, err := w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES('repo', ?)`, repoID.String()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", version)); err != nil {
			return err
		}
		return tx.Commit()
	}
	var id string
	err := w.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'repo'`).Scan(&id)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if v != version || err != nil || id != repoID.String() {
		return errReplace
	}
	return nil
}

// Close gibt den Index frei; der letzte Nutzer schließt ihn.
func (x *Index) Close() error {
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if x.refs--; x.refs > 0 {
		return nil
	}
	delete(shared.open, x.path)
	return errors.Join(x.r.Close(), x.w.Close())
}

// lock nimmt den Schreibzugriff und unterbricht dafür ein laufendes
// Einlesen: Eine Änderung an Ständen wartet nicht darauf.
func (x *Index) lock() func() {
	x.imu.Lock()
	if x.stop != nil {
		x.stop(ErrInterrupted)
	}
	x.imu.Unlock()
	x.write.Lock()
	return x.write.Unlock
}

// Snap ist ein Stand im Index.
type Snap struct {
	ID      backup.ID
	Created time.Time
	Files   int64
	Size    int64
	Ready   bool // eingelesen
	Broken  bool // Manifest nicht lesbar
	seq     int64
}

const (
	stateWaiting = 0
	stateReady   = 1
	stateBroken  = 2
)

type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// pcOf liefert die Nummer des PCs, 0 wenn es noch keine gibt.
func pcOf(ctx context.Context, q querier, pc backup.ID) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT id FROM pcs WHERE pc = ?`, pc.String()).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// Snaps liefert alle Stände des PCs, älteste zuerst, auch die noch nicht
// eingelesenen.
func (x *Index) Snaps(ctx context.Context, pc backup.ID) ([]Snap, error) {
	n, err := pcOf(ctx, x.r, pc)
	if err != nil || n == 0 {
		return nil, err
	}
	return snapsOf(ctx, x.r, n)
}

func snapsOf(ctx context.Context, q querier, pc int64) ([]Snap, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq, id, files, size, created, state FROM snaps WHERE pc = ? ORDER BY seq`, pc)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Snap
	for rows.Next() {
		var s Snap
		var id string
		var created int64
		var state int
		if err := rows.Scan(&s.seq, &id, &s.Files, &s.Size, &created, &state); err != nil {
			return nil, err
		}
		if s.ID, err = backup.ParseID(id); err != nil {
			return nil, err
		}
		s.Created, s.Ready, s.Broken = time.UnixMilli(created).UTC(), state == stateReady, state == stateBroken
		out = append(out, s)
	}
	return out, rows.Err()
}

// Next nennt den nächsten einzulesenden Stand: je PC die ältesten zuerst,
// weil Anhängen am wenigsten schreibt. left zählt alle wartenden.
func (x *Index) Next(ctx context.Context) (id backup.ID, left int, err error) {
	if err = x.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM snaps WHERE state = 0`).Scan(&left); err != nil || left == 0 {
		return id, left, err
	}
	var s string
	if err = x.r.QueryRowContext(ctx, `SELECT id FROM snaps WHERE state = 0 ORDER BY pc, seq LIMIT 1`).Scan(&s); err != nil {
		return id, left, err
	}
	id, err = backup.ParseID(s)
	return id, left, err
}

// RetryBroken lässt nicht lesbare Stände erneut einlesen, etwa nach dem
// Start.
func (x *Index) RetryBroken(ctx context.Context) error {
	defer x.lock()()
	_, err := x.w.ExecContext(ctx, `UPDATE snaps SET state = 0 WHERE state = 2`)
	return err
}

// Sync gleicht die Liste der Stände mit dem Repository ab: Neue warten auf
// Add, verschwundene fallen samt allem weg, was nur in ihnen stand. Hat sich
// ein Stand geändert, ohne dass RemovePath es hier nachgeholt hat, beginnt
// sein PC von vorn. Sync liest kein Manifest.
func (x *Index) Sync(ctx context.Context, rs *repo.Store) error {
	all, err := rs.Index.Snapshots(ctx, backup.ID{})
	if err != nil {
		return err
	}
	byPC := map[string][]repo.Snapshot{}
	for _, s := range all {
		byPC[s.PC.String()] = append(byPC[s.PC.String()], s)
	}
	same, err := x.inSync(ctx, byPC)
	if err != nil || same {
		return err
	}
	defer x.lock()()
	removed, err := x.sync(ctx, byPC)
	if err != nil {
		return err
	}
	if removed {
		x.scrub(ctx)
	}
	return nil
}

type known struct {
	pc, seq, revision int64
}

func knownSnaps(ctx context.Context, q querier) (map[string]map[string]known, map[string]int64, error) {
	pcs := map[string]int64{}
	out := map[string]map[string]known{}
	rows, err := q.QueryContext(ctx, `SELECT p.pc, p.id, COALESCE(s.id, ''), COALESCE(s.seq, 0), COALESCE(s.revision, 0) FROM pcs p LEFT JOIN snaps s ON s.pc = p.id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pc, id string
		var k known
		if err := rows.Scan(&pc, &k.pc, &id, &k.seq, &k.revision); err != nil {
			return nil, nil, err
		}
		pcs[pc] = k.pc
		if out[pc] == nil {
			out[pc] = map[string]known{}
		}
		if id != "" {
			out[pc][id] = k
		}
	}
	return out, pcs, rows.Err()
}

func (x *Index) inSync(ctx context.Context, byPC map[string][]repo.Snapshot) (bool, error) {
	have, _, err := knownSnaps(ctx, x.r)
	if err != nil || len(have) != len(byPC) {
		return false, err
	}
	for pc, snaps := range byPC {
		if len(have[pc]) != len(snaps) {
			return false, nil
		}
		for _, s := range snaps {
			if k, ok := have[pc][s.ID.String()]; !ok || k.revision != int64(s.Revision) {
				return false, nil
			}
		}
	}
	return true, nil
}

func (x *Index) sync(ctx context.Context, byPC map[string][]repo.Snapshot) (removed bool, err error) {
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	exec := func(q string, args ...any) {
		if err == nil {
			_, err = tx.ExecContext(ctx, q, args...)
		}
	}
	have, pcs, err := knownSnaps(ctx, tx)
	if err != nil {
		return false, err
	}
	for pc, n := range pcs {
		if len(byPC[pc]) == 0 {
			for _, t := range []string{"vers", "nodes", "snaps"} {
				exec(`DELETE FROM `+t+` WHERE pc = ?`, n)
			}
			exec(`DELETE FROM pcs WHERE id = ?`, n)
			removed = true
		}
	}
	for pc, snaps := range byPC {
		n, ok := pcs[pc]
		if !ok {
			var res sql.Result
			if res, err = tx.ExecContext(ctx, `INSERT INTO pcs(pc) VALUES(?)`, pc); err != nil {
				return false, err
			}
			n, _ = res.LastInsertId()
		}
		cur, want := have[pc], map[string]repo.Snapshot{}
		used := map[int64]bool{}
		for _, s := range snaps {
			want[s.ID.String()] = s
			if k, ok := cur[s.ID.String()]; ok && k.revision != int64(s.Revision) {
				// Geändert: alles neu, damit kein entfernter Name bleibt.
				for _, t := range []string{"vers", "nodes", "snaps"} {
					exec(`DELETE FROM `+t+` WHERE pc = ?`, n)
				}
				cur, removed = nil, true
			}
		}
		gone := false
		for id, k := range cur {
			if _, ok := want[id]; ok {
				used[k.seq] = true
				continue
			}
			exec(`DELETE FROM snaps WHERE pc = ? AND seq = ?`, n, k.seq)
			gone = true
		}
		if err != nil {
			return false, err
		}
		if gone {
			if err = dropUnused(ctx, tx, n); err != nil {
				return false, err
			}
			removed = true
		}
		for _, s := range snaps {
			if _, ok := cur[s.ID.String()]; ok {
				continue
			}
			seq := s.Created.UnixMilli()
			for used[seq] {
				seq++
			}
			used[seq] = true
			exec(`INSERT INTO snaps(pc, seq, id, revision, files, size, created, state) VALUES(?, ?, ?, ?, ?, ?, ?, 0)`,
				n, seq, s.ID.String(), s.Revision, s.Files, s.Size, s.Created.UnixMilli())
		}
	}
	if err != nil {
		return false, err
	}
	return removed, tx.Commit()
}

// dropUnused löscht Fassungen, die in keinem eingelesenen Stand mehr
// gelten, und Pfade ohne Fassung.
func dropUnused(ctx context.Context, tx *sql.Tx, pc int64) error {
	return deleteVers(ctx, tx, pc, `NOT EXISTS(SELECT 1 FROM snaps s WHERE s.pc = vers.pc AND s.state = 1 AND s.seq BETWEEN vers.a AND vers.b)`)
}

func deleteVers(ctx context.Context, tx *sql.Tx, pc int64, where string, args ...any) error {
	rows, err := tx.QueryContext(ctx, `DELETE FROM vers WHERE pc = ? AND `+where+` RETURNING node`, append([]any{pc}, args...)...)
	if err != nil {
		return err
	}
	nodes := map[int64]bool{}
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		nodes[n] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	st, err := tx.PrepareContext(ctx, `DELETE FROM nodes WHERE id = ?1 AND NOT EXISTS(SELECT 1 FROM vers WHERE pc = ?2 AND node = ?1)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for n := range nodes {
		if _, err := st.ExecContext(ctx, n, pc); err != nil {
			return err
		}
	}
	return nil
}

// scrub leert das WAL: Dort stünden gelöschte Namen sonst noch lesbar.
// Stört ein Leser, holt es der nächste Aufruf nach.
func (x *Index) scrub(ctx context.Context) {
	for range 20 {
		var busy, a, b int
		err := x.w.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &a, &b)
		if err != nil || busy == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}
