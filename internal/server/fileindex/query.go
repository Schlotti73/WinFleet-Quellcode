package fileindex

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Entry ist ein Eintrag eines Ordners in einem Stand.
type Entry struct {
	Name     string // bei Volumes die Bezeichnung
	Kind     manifest.Kind
	Size     int64
	Modified time.Time
	Target   string // Ziel einer Verknüpfung, bei Volumes die GUID
	Versions int    // Fassungen über alle Stände; 0: nicht bekannt
}

// IsContainer meldet Volume und Ordner.
func (e Entry) IsContainer() bool { return e.Kind == manifest.Volume || e.Kind == manifest.Dir }

// Branch ist ein Ordner im Baum.
type Branch struct {
	Name string
	Kids bool // enthält Ordner
}

// Folder ist der Inhalt eines Ordners in einem Stand.
type Folder struct {
	Path    []string // der gezeigte Ordner, leer: alle Volumes
	Missing bool     // der verlangte fehlt; gezeigt ist der nächste darüber
	Entries []Entry  // Ordner zuerst, dann nach Name
	More    int      // über limit hinaus
	// Tree sind die Ordner auf dem Weg: Tree[0] die Volumes, Tree[i] die
	// Unterordner von Path[:i].
	Tree [][]Branch
}

// SortEntries ordnet wie die Seite: Ordner zuerst, dann nach Name.
func SortEntries(list []Entry) {
	slices.SortFunc(list, func(a, b Entry) int {
		if a.IsContainer() != b.IsContainer() {
			if a.IsContainer() {
				return -1
			}
			return 1
		}
		return compareNames(a.Name, b.Name)
	})
}

// SortBranches ordnet Ordner nach Name.
func SortBranches(list []Branch) {
	slices.SortFunc(list, func(a, b Branch) int { return compareNames(a.Name, b.Name) })
}

func compareNames(a, b string) int {
	return cmp.Or(cmp.Compare(strings.ToLower(a), strings.ToLower(b)), cmp.Compare(a, b))
}

// CROSS JOIN legt bei SQLite die Reihenfolge fest: zuerst die Pfade, dann
// ihre Fassungen. Ohne Statistik wählt es sonst oft den Weg über alle
// Fassungen des PCs.

// target ist ein eingelesener Stand für Abfragen.
type target struct {
	pc, seq int64
}

func (x *Index) target(ctx context.Context, pc, snap backup.ID) (target, error) {
	var t target
	var state int
	err := x.r.QueryRowContext(ctx, `SELECT s.pc, s.seq, s.state FROM snaps s JOIN pcs p ON p.id = s.pc WHERE s.id = ? AND p.pc = ?`, snap.String(), pc.String()).Scan(&t.pc, &t.seq, &state)
	if errors.Is(err, sql.ErrNoRows) || err == nil && state != stateReady {
		return t, ErrNotIndexed
	}
	return t, err
}

// step sucht name unter parent im Stand, zuerst genau, dann ohne Rücksicht
// auf Groß- und Kleinschreibung. node 0: gibt es nicht.
func (x *Index) step(ctx context.Context, t target, parent int64, name string) (node int64, have string, v content, err error) {
	const sel = `SELECT n.id, n.name, v.kind, v.size, v.mtime, v.sum, v.target FROM nodes n %s CROSS JOIN vers v ON v.pc = n.pc AND v.node = n.id AND v.a <= ?3 AND v.b >= ?3 WHERE n.pc = ?1 AND n.parent = ?2 AND `
	for _, q := range []struct{ hint, where, arg string }{{"INDEXED BY nodes_child", "n.name = ?4", name}, {"INDEXED BY nodes_search", "n.low = ?4", strings.ToLower(name)}} {
		err = x.r.QueryRowContext(ctx, strings.Replace(sel, "%s", q.hint, 1)+q.where+` LIMIT 1`, t.pc, parent, t.seq, q.arg).
			Scan(&node, &have, &v.kind, &v.size, &v.mtime, &v.sum, &v.target)
		if !errors.Is(err, sql.ErrNoRows) {
			return node, have, v, err
		}
	}
	return 0, "", v, nil
}

// Folder liefert den Ordner path im Stand, höchstens limit Einträge, mit den
// Ordnern auf dem Weg dorthin.
func (x *Index) Folder(ctx context.Context, pc, snap backup.ID, path []string, limit int) (Folder, error) {
	var f Folder
	t, err := x.target(ctx, pc, snap)
	if err != nil {
		return f, err
	}
	var parent int64
	tree, err := x.branches(ctx, t, 0)
	if err != nil {
		return f, err
	}
	f.Tree = append(f.Tree, tree)
	for _, name := range path {
		node, have, v, err := x.step(ctx, t, parent, name)
		if err != nil {
			return f, err
		}
		if node == 0 || !container(v.kind) {
			f.Missing = true
			break
		}
		parent = node
		f.Path = append(f.Path, have)
		if tree, err = x.branches(ctx, t, node); err != nil {
			return f, err
		}
		f.Tree = append(f.Tree, tree)
	}
	rows, err := x.r.QueryContext(ctx, `SELECT n.id, n.name, v.a, v.b, v.kind, v.size, v.mtime, v.sum, v.target
		FROM nodes n INDEXED BY nodes_child CROSS JOIN vers v ON v.pc = n.pc AND v.node = n.id WHERE n.pc = ? AND n.parent = ? ORDER BY n.name, v.a`, t.pc, parent)
	if err != nil {
		return f, err
	}
	defer rows.Close()
	var id, last int64
	var list []ver
	var name, have string
	flush := func() {
		if i := slices.IndexFunc(list, func(v ver) bool { return v.covers(t.seq) }); i >= 0 {
			e := entryOf(have, list[i].content)
			if e.Kind == manifest.File || e.Kind == manifest.Hardlink {
				e.Versions = len(merge(list))
			}
			f.Entries = append(f.Entries, e)
		}
		list = list[:0]
	}
	for rows.Next() {
		var v ver
		if err := rows.Scan(&id, &name, &v.a, &v.b, &v.kind, &v.size, &v.mtime, &v.sum, &v.target); err != nil {
			return f, err
		}
		if id != last {
			flush()
			last, have = id, name
		}
		list = append(list, v)
	}
	if err := rows.Err(); err != nil {
		return f, err
	}
	flush()
	SortEntries(f.Entries)
	if limit > 0 && len(f.Entries) > limit {
		f.More, f.Entries = len(f.Entries)-limit, f.Entries[:limit]
	}
	return f, nil
}

func entryOf(name string, v content) Entry {
	e := Entry{Name: name, Kind: kindNames[v.kind], Size: v.size}
	if v.mtime != 0 {
		e.Modified = time.Unix(0, v.mtime)
	}
	if v.kind != kHardlink {
		e.Target = v.target
	}
	return e
}

func isFile(kind int) bool { return kind == kFile || kind == kHardlink }

// merge fasst Zeiträume mit gleichem Inhalt zusammen, älteste zuerst; eine
// Fassung ist nur, was sich im Inhalt unterscheidet. Als Zeit der Änderung
// gilt die jüngste. Ordner und Verknüpfungen fallen weg.
func merge(list []ver) []ver {
	var out []ver
	for _, v := range list {
		if !isFile(v.kind) {
			continue
		}
		if n := len(out) - 1; n >= 0 && out[n].size == v.size && out[n].sum == v.sum {
			out[n].b, out[n].mtime = v.b, v.mtime
			continue
		}
		out = append(out, v)
	}
	return out
}

// branches liefert die Ordner unter parent.
func (x *Index) branches(ctx context.Context, t target, parent int64) ([]Branch, error) {
	rows, err := x.r.QueryContext(ctx, `SELECT n.name, EXISTS(SELECT 1 FROM nodes c INDEXED BY nodes_dirs CROSS JOIN vers cv ON cv.pc = c.pc AND cv.node = c.id AND cv.a <= ?3 AND cv.b >= ?3 AND cv.kind <= 2
			WHERE c.parent = n.id AND c.dir = 1)
		FROM nodes n INDEXED BY nodes_dirs CROSS JOIN vers v ON v.pc = n.pc AND v.node = n.id AND v.a <= ?3 AND v.b >= ?3 AND v.kind <= 2
		WHERE n.parent = ?2 AND n.dir = 1 AND n.pc = ?1`, t.pc, parent, t.seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Branch
	for rows.Next() {
		var b Branch
		if err := rows.Scan(&b.Name, &b.Kids); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	SortBranches(out)
	return out, rows.Err()
}

// Branches liefert die Ordner unter path, für das Aufklappen im Baum.
func (x *Index) Branches(ctx context.Context, pc, snap backup.ID, path []string) ([]Branch, error) {
	t, err := x.target(ctx, pc, snap)
	if err != nil {
		return nil, err
	}
	var node int64
	for _, name := range path {
		var v content
		if node, _, v, err = x.step(ctx, t, node, name); err != nil {
			return nil, err
		}
		if node == 0 || !container(v.kind) {
			return nil, nil
		}
	}
	return x.branches(ctx, t, node)
}

// Lookup liefert einen Eintrag nach seinem Pfad; false, wenn es ihn im Stand
// nicht gibt.
func (x *Index) Lookup(ctx context.Context, pc, snap backup.ID, path []string) (Entry, bool, error) {
	t, err := x.target(ctx, pc, snap)
	if err != nil || len(path) == 0 {
		return Entry{}, false, err
	}
	var node int64
	var have string
	var v content
	for i, name := range path {
		if node, have, v, err = x.step(ctx, t, node, name); err != nil || node == 0 {
			return Entry{}, false, err
		}
		if i < len(path)-1 && !container(v.kind) {
			return Entry{}, false, nil
		}
	}
	return entryOf(have, v), true, nil
}

// Version ist eine Fassung einer Datei.
type Version struct {
	Size        int64
	Modified    time.Time
	First, Last time.Time // Stände, in denen sie gesichert ist
	Snapshot    backup.ID // der neueste davon
	Current     bool      // im neuesten Stand
}

// Versions liefert die Fassungen der Datei path, neueste zuerst.
func (x *Index) Versions(ctx context.Context, pc backup.ID, path []string) ([]Version, error) {
	n, err := pcOf(ctx, x.r, pc)
	if err != nil || n == 0 {
		return nil, err
	}
	snaps, err := x.ready(ctx, n)
	if err != nil {
		return nil, err
	}
	var node int64
	for _, name := range path {
		// Über alle Stände: Die Datei muss im gezeigten nicht mehr da sein.
		err := x.r.QueryRowContext(ctx, `SELECT id FROM nodes WHERE pc = ? AND parent = ? AND name = ?`, n, node, name).Scan(&node)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if node == 0 {
		return nil, nil
	}
	list, err := x.versOf(ctx, n, node)
	if err != nil {
		return nil, err
	}
	var out []Version
	for _, v := range merge(list) {
		if w, ok := versionOf(v, snaps); ok {
			out = append(out, w)
		}
	}
	slices.Reverse(out)
	return out, nil
}

// ready liefert die eingelesenen Stände, älteste zuerst.
func (x *Index) ready(ctx context.Context, pc int64) ([]Snap, error) {
	all, err := snapsOf(ctx, x.r, pc)
	return slices.DeleteFunc(all, func(s Snap) bool { return !s.Ready }), err
}

func (x *Index) versOf(ctx context.Context, pc, node int64) ([]ver, error) {
	rows, err := x.r.QueryContext(ctx, `SELECT a, b, kind, size, mtime, sum, target FROM vers WHERE pc = ? AND node = ? ORDER BY a`, pc, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ver
	for rows.Next() {
		var v ver
		if err := rows.Scan(&v.a, &v.b, &v.kind, &v.size, &v.mtime, &v.sum, &v.target); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// within liefert die Stände im Zeitraum a…b als Teil der sortierten Liste.
func within(snaps []Snap, a, b int64) []Snap {
	i, _ := slices.BinarySearchFunc(snaps, a, func(s Snap, t int64) int { return cmp.Compare(s.seq, t) })
	j, _ := slices.BinarySearchFunc(snaps, b+1, func(s Snap, t int64) int { return cmp.Compare(s.seq, t) })
	return snaps[i:max(i, j)]
}

func versionOf(v ver, snaps []Snap) (Version, bool) {
	in := within(snaps, v.a, v.b)
	if len(in) == 0 {
		return Version{}, false
	}
	last := in[len(in)-1]
	w := Version{Size: v.size, First: in[0].Created, Last: last.Created, Snapshot: last.ID, Current: last.seq == snaps[len(snaps)-1].seq}
	if v.mtime != 0 {
		w.Modified = time.Unix(0, v.mtime)
	}
	return w, true
}

// Query ist eine Suche über alle Stände eines PCs. Mit * oder ? gilt Text
// als Muster für den ganzen Namen, sonst müssen alle Wörter darin vorkommen,
// jeweils ohne Rücksicht auf Groß- und Kleinschreibung.
type Query struct {
	Text    string
	Folder  []string  // nur darin und darunter
	From    time.Time // Zeitraum, einschließlich; leer: offen
	To      time.Time // ausschließlich
	Changed bool      // Zeitraum meint „geändert“, sonst „gesichert“
	Deleted bool      // nur, was im neuesten Stand fehlt
	Limit   int
}

// Hit ist ein Treffer.
type Hit struct {
	Entry
	Path     []string
	Last     time.Time // neuester passender Stand
	Snapshot backup.ID
	Gone     bool // fehlt im neuesten Stand
}

// Search sucht Namen, sortiert nach Name; more: Es gibt weitere.
func (x *Index) Search(ctx context.Context, pc backup.ID, q Query) (hits []Hit, more bool, err error) {
	n, err := pcOf(ctx, x.r, pc)
	if err != nil || n == 0 {
		return nil, false, err
	}
	snaps, err := x.ready(ctx, n)
	if err != nil || len(snaps) == 0 {
		return nil, false, err
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	if text == "" {
		return nil, false, nil
	}
	args := []any{n}
	where := ""
	if strings.ContainsAny(text, "*?") {
		where = " AND n.low GLOB ?"
		args = append(args, strings.ReplaceAll(text, "[", "[[]"))
	} else {
		for _, w := range strings.Fields(text) {
			where += " AND instr(n.low, ?) > 0"
			args = append(args, w)
		}
	}
	// Vorauswahl in der Datenbank; match prüft danach genau.
	const has = `EXISTS(SELECT 1 FROM vers w WHERE w.pc = n.pc AND w.node = n.id AND `
	if q.Deleted {
		newest := snaps[len(snaps)-1].seq
		if len(strings.Trim(text, "*?")) < 3 {
			// Fast alles passt, etwa bei *: Ein Durchgang über die Fassungen
			// ist schneller als je Name einmal nachzusehen.
			where += " AND n.id IN (SELECT node FROM vers WHERE pc = ? GROUP BY node HAVING MAX(b) < ?)"
			args = append(args, n, newest)
		} else {
			where += " AND NOT " + has + "w.b >= ?)"
			args = append(args, newest)
		}
	}
	if !q.From.IsZero() || !q.To.IsZero() {
		cond, lo, hi := "w.b >= ? AND w.a < ?)", int64(0), int64(open)
		if q.Changed {
			cond, hi = "w.mtime >= ? AND w.mtime < ?)", math.MaxInt64
		}
		at := func(t time.Time) int64 {
			if q.Changed {
				return t.UnixNano()
			}
			return t.UnixMilli()
		}
		if !q.From.IsZero() {
			lo = at(q.From)
		}
		if !q.To.IsZero() {
			hi = at(q.To)
		}
		where += " AND " + has + cond
		args = append(args, lo, hi)
	}
	with := ""
	if len(q.Folder) > 0 {
		var node int64
		for _, name := range q.Folder {
			err := x.r.QueryRowContext(ctx, `SELECT id FROM nodes WHERE pc = ? AND parent = ? AND name = ?`, n, node, name).Scan(&node)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
		}
		with = `WITH RECURSIVE sub(id) AS (SELECT ? UNION ALL SELECT c.id FROM sub JOIN nodes c INDEXED BY nodes_dirs ON c.parent = sub.id AND c.dir = 1) `
		where += ` AND n.parent IN (SELECT id FROM sub)`
		args = append([]any{node}, args...)
	}
	// In der Reihenfolge von nodes_search: So endet die Suche mit dem Limit,
	// statt erst alles zu sammeln und zu sortieren.
	rows, err := x.r.QueryContext(ctx, with+`SELECT n.id, n.parent, n.name, v.a, v.b, v.kind, v.size, v.mtime, v.sum, v.target
		FROM nodes n INDEXED BY nodes_search CROSS JOIN vers v ON v.pc = n.pc AND v.node = n.id
		WHERE n.pc = ?`+where+` ORDER BY n.low, n.parent, n.id, v.a`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	type cand struct {
		id, parent int64
		name       string
		vers       []ver
	}
	var c cand
	var found []cand
	var res []Hit
	full := false
	flush := func() {
		if c.id == 0 || full {
			return
		}
		h, ok := match(c.name, c.vers, snaps, q)
		if !ok {
			return
		}
		if len(res) == q.Limit {
			full = true
			return
		}
		res = append(res, h)
		found = append(found, cand{id: c.id, parent: c.parent, name: c.name})
	}
	for rows.Next() && !full {
		var id, parent int64
		var name string
		var v ver
		if err := rows.Scan(&id, &parent, &name, &v.a, &v.b, &v.kind, &v.size, &v.mtime, &v.sum, &v.target); err != nil {
			return nil, false, err
		}
		if id != c.id {
			flush()
			c = cand{id: id, parent: parent, name: name, vers: c.vers[:0]}
		}
		c.vers = append(c.vers, v)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	flush()
	rows.Close()
	paths := map[int64][]string{0: nil}
	for i := range res {
		p, err := x.pathOf(ctx, found[i].parent, paths)
		if err != nil {
			return nil, false, err
		}
		res[i].Path = append(slices.Clip(p), found[i].name)
	}
	return res, full, nil
}

// match prüft die Fassungen eines Pfads gegen Zeitraum und „nur gelöschte“
// und liefert die neueste passende.
func match(name string, vers []ver, snaps []Snap, q Query) (Hit, bool) {
	newest := snaps[len(snaps)-1].seq
	last := vers[len(vers)-1]
	gone := last.b < newest
	if q.Deleted && !gone {
		return Hit{}, false
	}
	for i := len(vers) - 1; i >= 0; i-- {
		v := vers[i]
		in := within(snaps, v.a, v.b)
		if q.Changed {
			t := time.Unix(0, v.mtime)
			if v.mtime == 0 || !q.From.IsZero() && t.Before(q.From) || !q.To.IsZero() && !t.Before(q.To) {
				continue
			}
		} else {
			for len(in) > 0 && !q.To.IsZero() && !in[len(in)-1].Created.Before(q.To) {
				in = in[:len(in)-1]
			}
			if len(in) > 0 && !q.From.IsZero() && in[len(in)-1].Created.Before(q.From) {
				in = nil
			}
		}
		if len(in) == 0 {
			continue
		}
		s := in[len(in)-1]
		h := Hit{Entry: entryOf(name, v.content), Last: s.Created, Snapshot: s.ID, Gone: gone}
		if isFile(v.kind) {
			h.Versions = len(merge(vers))
		}
		return h, true
	}
	return Hit{}, false
}

func (x *Index) pathOf(ctx context.Context, node int64, memo map[int64][]string) ([]string, error) {
	if p, ok := memo[node]; ok {
		return p, nil
	}
	var parent int64
	var name string
	if err := x.r.QueryRowContext(ctx, `SELECT parent, name FROM nodes WHERE id = ?`, node).Scan(&parent, &name); err != nil {
		return nil, err
	}
	up, err := x.pathOf(ctx, parent, memo)
	if err != nil {
		return nil, err
	}
	p := append(slices.Clip(up), name)
	memo[node] = p
	return p, nil
}
