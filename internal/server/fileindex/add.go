package fileindex

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Arten in vers.kind.
const (
	kVolume = iota + 1
	kDir
	kFile
	kSymlink
	kJunction
	kHardlink
)

var kinds = map[manifest.Kind]int{manifest.Volume: kVolume, manifest.Dir: kDir, manifest.File: kFile,
	manifest.Symlink: kSymlink, manifest.Junction: kJunction, manifest.Hardlink: kHardlink}

var kindNames = func() map[int]manifest.Kind {
	m := map[int]manifest.Kind{}
	for k, n := range kinds {
		m[n] = k
	}
	return m
}()

func container(kind int) bool { return kind == kVolume || kind == kDir }

// content ist eine Fassung ohne ihren Zeitraum.
type content struct {
	kind        int
	size, mtime int64
	sum         int64
	target      string
}

type ver struct {
	a, b int64
	content
}

func (v ver) covers(s int64) bool { return v.a <= s && s <= v.b }

type child struct {
	node int64
	dir  bool
	vers []ver
	seen bool
}

// frame ist ein Ordner auf dem Weg durch das Manifest.
type frame struct {
	entry uint64
	node  int64
	kids  map[string]*child
}

// fileRef ist, was ein Hardlink von seiner Datei braucht.
type fileRef struct {
	size, sum, node int64
}

// adder trägt einen Stand ein. p und n sind die eingelesenen Stände davor
// und danach, 0 wenn es keinen gibt.
type adder struct {
	ctx     context.Context
	tx      *sql.Tx
	pc      int64
	s, p, n int64
	stmt    map[string]*sql.Stmt
	stack   []frame
	files   map[uint64]fileRef
}

// Add liest das Manifest eines wartenden Stands ein. Kommt eine Änderung an
// Ständen dazwischen, endet es mit ErrInterrupted und ändert nichts. Ein
// unlesbares Manifest wird vermerkt und gilt als erledigt; der Fehler kommt
// trotzdem zurück.
func (x *Index) Add(ctx context.Context, rs *repo.Store, id backup.ID) error {
	x.write.Lock()
	defer x.write.Unlock()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	x.imu.Lock()
	x.stop = stop
	x.imu.Unlock()
	defer func() {
		x.imu.Lock()
		x.stop = nil
		x.imu.Unlock()
	}()
	err := x.add(ctx, rs, id)
	if err != nil && ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if errors.Is(err, ErrManifest) {
		if _, serr := x.w.ExecContext(ctx, `UPDATE snaps SET state = 2 WHERE id = ?`, id.String()); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

// ErrManifest: Das Manifest eines Stands ist nicht lesbar.
var ErrManifest = errors.New("Manifest nicht lesbar")

func (x *Index) add(ctx context.Context, rs *repo.Store, id backup.ID) error {
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a := &adder{ctx: ctx, tx: tx, stmt: map[string]*sql.Stmt{}, files: map[uint64]fileRef{}}
	var state int
	var revision int64
	err = tx.QueryRowContext(ctx, `SELECT pc, seq, state, revision FROM snaps WHERE id = ?`, id.String()).Scan(&a.pc, &a.s, &state, &revision)
	if errors.Is(err, sql.ErrNoRows) || err == nil && state != stateWaiting {
		return nil // inzwischen gelöscht oder eingelesen
	}
	if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT MAX(seq) FROM snaps WHERE pc = ?1 AND state = 1 AND seq < ?2), 0),
		COALESCE((SELECT MIN(seq) FROM snaps WHERE pc = ?1 AND state = 1 AND seq > ?2), 0)`, a.pc, a.s).Scan(&a.p, &a.n); err != nil {
		return err
	}
	snap, err := rs.Repo.ReadSnapshot(id)
	if errors.Is(err, repo.ErrNotFound) {
		return nil // gerade gelöscht; Sync räumt auf
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrManifest, err)
	}
	if int64(snap.Revision) != revision {
		return nil // gerade geändert; Sync stellt es richtig
	}
	if err := a.read(rs, snap); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE snaps SET state = 1 WHERE id = ?`, id.String()); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *adder) read(rs *repo.Store, snap repo.Snapshot) error {
	mr, err := manifest.NewReader(rs.Open(a.ctx, snap.Manifest))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrManifest, err)
	}
	kids, err := a.load(0)
	if err != nil {
		return err
	}
	a.stack = []frame{{kids: kids}}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrManifest, err)
		}
		for a.stack[len(a.stack)-1].entry != e.Parent {
			if len(a.stack) == 1 {
				return fmt.Errorf("%w: Eintrag %d nicht in Tiefensuche", ErrManifest, e.ID)
			}
			if err := a.leave(); err != nil {
				return err
			}
		}
		if err := a.entry(e); err != nil {
			return err
		}
	}
	for len(a.stack) > 0 {
		if err := a.leave(); err != nil {
			return err
		}
	}
	return nil
}

func (a *adder) prepare(q string) (*sql.Stmt, error) {
	if st := a.stmt[q]; st != nil {
		return st, nil
	}
	st, err := a.tx.PrepareContext(a.ctx, q)
	if err == nil {
		a.stmt[q] = st // endet mit der Transaktion
	}
	return st, err
}

func (a *adder) exec(q string, args ...any) (sql.Result, error) {
	st, err := a.prepare(q)
	if err != nil {
		return nil, err
	}
	return st.ExecContext(a.ctx, args...)
}

// load liest, was unter parent bekannt ist, mit den Fassungen zwischen dem
// Stand davor und dem danach.
func (a *adder) load(parent int64) (map[string]*child, error) {
	st, err := a.prepare(`SELECT n.id, n.dir, n.name, COALESCE(v.a, 0), COALESCE(v.b, 0), COALESCE(v.kind, 0), COALESCE(v.size, 0), COALESCE(v.mtime, 0), COALESCE(v.sum, 0), COALESCE(v.target, '')
		FROM nodes n LEFT JOIN vers v ON v.pc = n.pc AND v.node = n.id AND v.b >= ?3 AND v.a <= ?4 WHERE n.pc = ?1 AND n.parent = ?2`)
	if err != nil {
		return nil, err
	}
	to := a.n
	if to == 0 {
		to = open
	}
	rows, err := st.QueryContext(a.ctx, a.pc, parent, a.p, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	kids := map[string]*child{}
	for rows.Next() {
		var id int64
		var dir bool
		var name string
		var v ver
		if err := rows.Scan(&id, &dir, &name, &v.a, &v.b, &v.kind, &v.size, &v.mtime, &v.sum, &v.target); err != nil {
			return nil, err
		}
		c := kids[name]
		if c == nil {
			c = &child{node: id, dir: dir}
			kids[name] = c
		}
		if v.kind != 0 {
			c.vers = append(c.vers, v)
		}
	}
	return kids, rows.Err()
}

func (a *adder) entry(e manifest.Entry) error {
	f := &a.stack[len(a.stack)-1]
	name := e.Name
	v := content{kind: kinds[e.Kind], size: e.Size, mtime: e.ModTime, target: e.Target}
	switch e.Kind {
	case manifest.Volume:
		name, v.target = VolumeName(e), e.Name
		if c := f.kids[name]; c != nil && c.seen {
			name = e.Name // zwei Volumes mit derselben Bezeichnung
		}
	case manifest.File:
		v.sum = fingerprint(e.Chunks)
	case manifest.Hardlink:
		r := a.files[e.Link]
		v.size, v.sum, v.target = r.size, r.sum, strconv.FormatInt(r.node, 10)
	}
	c := f.kids[name]
	isDir := container(v.kind)
	fresh := c == nil
	if fresh {
		res, err := a.exec(`INSERT INTO nodes(pc, parent, dir, name, low) VALUES(?, ?, ?, ?, ?)`, a.pc, f.node, isDir, name, strings.ToLower(name))
		if err != nil {
			return err
		}
		c = &child{dir: isDir}
		if c.node, err = res.LastInsertId(); err != nil {
			return err
		}
		f.kids[name] = c
	} else if c.seen {
		return fmt.Errorf("%w: Eintrag %d doppelt", ErrManifest, e.ID)
	}
	c.seen = true
	if e.Kind == manifest.File {
		a.files[e.ID] = fileRef{v.size, v.sum, c.node}
	}
	if isDir && !c.dir {
		if _, err := a.exec(`UPDATE nodes SET dir = 1 WHERE id = ?`, c.node); err != nil {
			return err
		}
	}
	if err := a.put(c, &v); err != nil {
		return err
	}
	switch {
	case isDir:
		next := frame{entry: e.ID, node: c.node, kids: map[string]*child{}}
		if !fresh {
			var err error
			if next.kids, err = a.load(c.node); err != nil {
				return err
			}
		}
		a.stack = append(a.stack, next)
	case c.dir && !fresh: // war ein Ordner
		return a.goneBelow(c.node)
	}
	return nil
}

// leave schließt einen Ordner ab: Was das Manifest nicht nennt, gibt es in
// diesem Stand nicht.
func (a *adder) leave() error {
	f := a.stack[len(a.stack)-1]
	a.stack = a.stack[:len(a.stack)-1]
	return a.goneAll(f.kids)
}

func (a *adder) goneBelow(node int64) error {
	kids, err := a.load(node)
	if err != nil {
		return err
	}
	return a.goneAll(kids)
}

func (a *adder) goneAll(kids map[string]*child) error {
	for _, c := range kids {
		if c.seen || !slices.ContainsFunc(c.vers, func(v ver) bool { return v.covers(a.s) }) {
			continue
		}
		if err := a.put(c, nil); err != nil {
			return err
		}
		if c.dir {
			if err := a.goneBelow(c.node); err != nil {
				return err
			}
		}
	}
	return nil
}

// put trägt ein, was der Pfad im Stand s ist; nil: nicht da. c.vers sind
// seine Fassungen zwischen p und n.
func (a *adder) put(c *child, e *content) error {
	end := a.s
	if a.n == 0 {
		end = open
	}
	insert := func(from, to int64, v content) error {
		_, err := a.exec(`INSERT INTO vers(pc, node, a, b, kind, size, mtime, sum, target) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.pc, c.node, from, to, v.kind, v.size, v.mtime, v.sum, v.target)
		return err
	}
	until := func(v ver, b int64) error {
		_, err := a.exec(`UPDATE vers SET b = ? WHERE pc = ? AND node = ? AND a = ?`, b, a.pc, c.node, v.a)
		return err
	}
	remove := func(v ver) error {
		_, err := a.exec(`DELETE FROM vers WHERE pc = ? AND node = ? AND a = ?`, a.pc, c.node, v.a)
		return err
	}
	slices.SortFunc(c.vers, func(x, y ver) int { return cmp.Compare(x.a, y.a) })
	for _, v := range c.vers {
		if !v.covers(a.s) {
			continue
		}
		if e != nil && v.content == *e {
			if a.n == 0 && v.b != open {
				return until(v, open)
			}
			return nil
		}
		// Gilt über s hinweg, ist dort aber anders: davor und danach bleiben.
		left, right := a.p != 0 && v.covers(a.p), a.n != 0 && v.covers(a.n)
		if left {
			if err := until(v, a.p); err != nil {
				return err
			}
		} else if err := remove(v); err != nil {
			return err
		}
		if right {
			if err := insert(a.n, v.b, v.content); err != nil {
				return err
			}
		}
		if e == nil {
			return nil
		}
		return insert(a.s, end, *e)
	}
	if e == nil {
		return nil
	}
	for _, v := range c.vers {
		if v.content != *e {
			continue
		}
		if a.p != 0 && v.covers(a.p) {
			return until(v, end)
		}
		if a.n != 0 && v.covers(a.n) {
			if err := remove(v); err != nil {
				return err
			}
			return insert(a.s, v.b, v.content)
		}
	}
	return insert(a.s, end, *e)
}

// VolumeName ist die Bezeichnung eines Volumes, sonst seine GUID.
func VolumeName(e manifest.Entry) string {
	if e.Label != "" {
		return e.Label
	}
	return e.Name
}

func fingerprint(chunks []backup.Hash) int64 {
	h := sha256.New()
	for _, c := range chunks {
		h.Write(c[:])
	}
	return int64(binary.BigEndian.Uint64(h.Sum(nil)))
}

// RemovePath nimmt einen Pfad mit allem darunter aus allen Ständen des PCs,
// nachdem er aus den Manifesten entfernt ist (I20), samt der Hardlinks auf
// Dateien darin. Danach gelten die Revisionen aus dem Repository.
func (x *Index) RemovePath(ctx context.Context, rs *repo.Store, pc backup.ID, path string) error {
	parts, err := manifest.SplitPath(path)
	if err != nil {
		return err
	}
	snaps, err := rs.Index.Snapshots(ctx, pc)
	if err != nil {
		return err
	}
	defer x.lock()()
	tx, err := x.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	n, err := pcOf(ctx, tx, pc)
	if err != nil || n == 0 {
		return err
	}
	// Alle Pfade, die ohne Rücksicht auf Groß- und Kleinschreibung passen.
	level := []int64{0}
	for i, part := range parts {
		var next []int64
		for _, parent := range level {
			ids, err := matching(ctx, tx, n, parent, part, i == 0)
			if err != nil {
				return err
			}
			next = append(next, ids...)
		}
		level = next
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS gone(id INTEGER PRIMARY KEY)`); err != nil {
		return err
	}
	for _, id := range level {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO gone(id) WITH RECURSIVE sub(id) AS (SELECT ?2 UNION ALL SELECT c.id FROM sub JOIN nodes c ON c.pc = ?1 AND c.parent = sub.id) SELECT id FROM sub`, n, id); err != nil {
			return err
		}
	}
	if err := deleteVers(ctx, tx, n, `(node IN (SELECT id FROM gone) OR kind = ? AND CAST(target AS INTEGER) IN (SELECT id FROM gone))`, kHardlink); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE gone`); err != nil {
		return err
	}
	for _, s := range snaps {
		if _, err := tx.ExecContext(ctx, `UPDATE snaps SET revision = ?, files = ?, size = ? WHERE id = ?`, s.Revision, s.Files, s.Size, s.ID.String()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	x.scrub(ctx)
	return nil
}

// matching liefert die Einträge unter parent mit dem Namen; Volumes auch
// über ihre GUID.
func matching(ctx context.Context, tx *sql.Tx, pc, parent int64, name string, volume bool) ([]int64, error) {
	q := `SELECT id, name, '' FROM nodes WHERE pc = ? AND parent = ?`
	if volume {
		q = `SELECT DISTINCT n.id, n.name, v.target FROM nodes n CROSS JOIN vers v ON v.pc = n.pc AND v.node = n.id WHERE n.pc = ? AND n.parent = ?`
	}
	rows, err := tx.QueryContext(ctx, q, pc, parent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		var have, guid string
		if err := rows.Scan(&id, &have, &guid); err != nil {
			return nil, err
		}
		if strings.EqualFold(have, name) || volume && strings.EqualFold(guid, name) {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}
