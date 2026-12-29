package repo

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Store verbindet Repository und Index: Chunks dedupliziert ablegen und
// laden, Stände abschließen, Pfade entfernen, den Index neu aufbauen.
type Store struct {
	Repo  *Repo
	Index *Index
}

// NewStore verbindet ein geöffnetes Repository mit seinem Index.
func NewStore(r *Repo, x *Index) *Store { return &Store{Repo: r, Index: x} }

// Session schreibt Chunks in eigene Packs, etwa für einen Sicherungslauf.
// Mehrere Sessions dürfen gleichzeitig laufen (I17). Laden zwei denselben
// neuen Chunk hoch, liegt er zweimal in den Packs, im Index aber einmal.
//
// Ein voller Pack wird nebenher abgeschlossen (fsync, Ablage, Index), während
// der nächste sich schon füllt; auf einer langsamen Platte ist das der
// größte Teil der Zeit. Mehr als einer ist nie unterwegs. Gespeichert ist
// alles erst nach Flush, vorher darf kein Stand abgeschlossen werden. Jede
// Session endet deshalb mit Flush oder Abort. Schlägt ein Abschluss fehl,
// nimmt die Session nichts mehr an.
type Session struct {
	s       *Store
	pw      *PackWriter
	pending map[backup.Hash]bool // im offenen Pack, noch nicht im Index
	closing *closingPack
	err     error
}

// closingPack ist ein voller Pack, der gerade abgeschlossen wird.
type closingPack struct {
	hashes map[backup.Hash]bool
	done   chan struct{}
	err    error // gültig, sobald done geschlossen ist
}

// NewSession beginnt eine Session.
func (s *Store) NewSession() *Session {
	return &Session{s: s, pending: map[backup.Hash]bool{}}
}

// Put prüft den Hash eines Chunks und speichert ihn, wenn er noch fehlt.
// stored meldet, ob er neu war.
func (ss *Session) Put(ctx context.Context, t BlobType, h backup.Hash, raw []byte) (stored bool, err error) {
	if len(raw) > chunker.MaxSize {
		return false, fmt.Errorf("Chunk mit %d Byte größer als %d", len(raw), chunker.MaxSize)
	}
	if backup.Sum(raw) != h {
		return false, fmt.Errorf("%w: %s", ErrHashMismatch, h)
	}
	return ss.put(ctx, t, h, raw)
}

func (ss *Session) put(ctx context.Context, t BlobType, h backup.Hash, raw []byte) (bool, error) {
	if ss.err != nil {
		return false, ss.err
	}
	if ss.pending[h] || ss.closing != nil && ss.closing.hashes[h] {
		return false, nil
	}
	if ok, err := ss.s.Index.Has(ctx, h); err != nil || ok {
		return false, err
	}
	if ss.pw == nil {
		pw, err := ss.s.Repo.NewPack()
		if err != nil {
			return false, err
		}
		ss.pw = pw
	}
	if _, err := ss.pw.Add(t, h, raw); err != nil {
		return false, err
	}
	ss.pending[h] = true
	if ss.pw.Size() >= TargetPackSize || ss.pw.Len() >= maxBlobs {
		return true, ss.closePack(ctx)
	}
	return true, nil
}

// closePack schließt den offenen Pack nebenher ab und trägt ihn in den Index
// ein. Vorher wartet es auf den vorigen.
func (ss *Session) closePack(ctx context.Context) error {
	if err := ss.wait(); err != nil {
		return err
	}
	pw, c := ss.pw, &closingPack{hashes: ss.pending, done: make(chan struct{})}
	ss.pw, ss.pending, ss.closing = nil, map[backup.Hash]bool{}, c
	// Die Anfrage, die den Pack gefüllt hat, ist vorher zu Ende.
	ctx = context.WithoutCancel(ctx)
	go func() {
		defer close(c.done)
		info, err := pw.Finish()
		if err == nil {
			err = ss.s.Index.AddPack(ctx, info)
		}
		c.err = err
	}()
	return nil
}

// wait wartet auf den Pack, der gerade abgeschlossen wird.
func (ss *Session) wait() error {
	if c := ss.closing; c != nil {
		<-c.done
		ss.closing = nil
		if ss.err == nil {
			ss.err = c.err
		}
	}
	return ss.err
}

// PutStream zerlegt einen Datenstrom und speichert die fehlenden Chunks.
// Es liefert die Chunk-Liste und die Größe.
func (ss *Session) PutStream(ctx context.Context, t BlobType, r io.Reader) ([]backup.Hash, int64, error) {
	c := chunker.New(r)
	var out []backup.Hash
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return out, size, nil
		}
		if err != nil {
			return nil, 0, err
		}
		h := backup.Sum(b)
		if _, err := ss.put(ctx, t, h, b); err != nil {
			return nil, 0, err
		}
		out = append(out, h)
		size += int64(len(b))
	}
}

// Flush schließt den offenen Pack ab, trägt ihn in den Index ein und wartet,
// bis alles gespeichert ist. Stürzt der Server dazwischen ab, liegt der Pack
// ohne Index-Eintrag da; Reconcile holt ihn nach.
func (ss *Session) Flush(ctx context.Context) error {
	if err := ss.wait(); err != nil || ss.pw == nil {
		return err
	}
	if err := ss.closePack(ctx); err != nil {
		return err
	}
	return ss.wait()
}

// Abort verwirft den offenen Pack. Schon abgeschlossene Packs bleiben; der
// nächste Lauf lädt nur den Rest hoch (Abschnitt 4, Abbruch).
func (ss *Session) Abort() {
	ss.wait()
	if ss.pw != nil {
		ss.pw.Abort()
		ss.pw = nil
	}
	clear(ss.pending)
}

// Load liefert einen geprüften Chunk.
func (s *Store) Load(ctx context.Context, h backup.Hash) ([]byte, error) {
	b, err := s.Index.Lookup(ctx, h)
	if err != nil {
		return nil, err
	}
	return s.Repo.ReadBlob(b)
}

// Open liefert die Chunks hintereinander als Datenstrom, etwa ein Manifest
// oder eine Datei.
func (s *Store) Open(ctx context.Context, hashes []backup.Hash) io.Reader {
	return &chainReader{ctx: ctx, s: s, hashes: hashes}
}

type chainReader struct {
	ctx    context.Context
	s      *Store
	hashes []backup.Hash
	cur    []byte
	err    error
}

func (c *chainReader) Read(p []byte) (int, error) {
	for len(c.cur) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if len(c.hashes) == 0 {
			return 0, io.EOF
		}
		c.cur, c.err = c.s.Load(c.ctx, c.hashes[0])
		c.hashes = c.hashes[1:]
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

// scanManifest liest ein Manifest, zählt Dateien und Größe und trägt jeden
// Chunk als vom PC genutzt ein. missing zählt Chunks, die nicht im Index
// stehen.
func (s *Store) scanManifest(ctx context.Context, tx *sql.Tx, man []backup.Hash) (snap Snapshot, missing int64, err error) {
	mr, err := manifest.NewReader(s.Open(ctx, man))
	if err != nil {
		return Snapshot{}, 0, err
	}
	h := mr.Header()
	snap = Snapshot{ID: h.Snapshot, PC: h.PC, Created: h.Created.UTC(), Manifest: man}
	ins, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO refs(hash, pc) VALUES(?, ?)`)
	if err != nil {
		return Snapshot{}, 0, err
	}
	defer ins.Close()
	has, err := tx.PrepareContext(ctx, `SELECT 1 FROM blobs WHERE hash = ?`)
	if err != nil {
		return Snapshot{}, 0, err
	}
	defer has.Close()
	pc := h.PC.String()
	ref := func(c backup.Hash) error {
		var one int
		switch err := has.QueryRowContext(ctx, c[:]).Scan(&one); {
		case errors.Is(err, sql.ErrNoRows):
			missing++
			return nil
		case err != nil:
			return err
		}
		_, err := ins.ExecContext(ctx, c[:], pc)
		return err
	}
	for _, c := range man {
		if err := ref(c); err != nil {
			return Snapshot{}, 0, err
		}
	}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			return snap, missing, nil
		}
		if err != nil {
			return Snapshot{}, 0, err
		}
		if e.Kind != manifest.File {
			continue
		}
		snap.Files++
		snap.Size += e.Size
		for _, c := range e.Chunks {
			if err := ref(c); err != nil {
				return Snapshot{}, 0, err
			}
		}
	}
}

// Commit schließt einen Stand ab: Das Manifest muss gespeichert sein und
// jeder Chunk darin auch. Erst damit ist der Stand gültig (Abschnitt 4,
// Schritt 8).
func (s *Store) Commit(ctx context.Context, man []backup.Hash) (Snapshot, error) {
	if len(man) == 0 {
		return Snapshot{}, errors.New("Stand ohne Manifest")
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	snap, err := s.commitTx(ctx, tx, man)
	if err != nil {
		return Snapshot{}, err
	}
	return snap, tx.Commit()
}

// commitTx trägt den Stand ein und schreibt seine Datei; den Abschluss der
// Transaktion macht der Aufrufer.
func (s *Store) commitTx(ctx context.Context, tx *sql.Tx, man []backup.Hash) (Snapshot, error) {
	snap, missing, err := s.scanManifest(ctx, tx, man)
	if err != nil {
		return Snapshot{}, err
	}
	if missing > 0 {
		return Snapshot{}, fmt.Errorf("Stand %s unvollständig: %d Chunks fehlen", snap.ID, missing)
	}
	var one int
	switch err := tx.QueryRowContext(ctx, `SELECT 1 FROM snapshots WHERE id = ? UNION ALL SELECT 1 FROM deleted WHERE id = ?`,
		snap.ID.String(), snap.ID.String()).Scan(&one); {
	case err == nil:
		return Snapshot{}, fmt.Errorf("Stand %s schon vorhanden", snap.ID)
	case !errors.Is(err, sql.ErrNoRows):
		return Snapshot{}, err
	}
	snap.Revision = 1
	// Erst die Datei, dann der Index: Fehlt der Index-Eintrag, holt ihn
	// Rebuild nach; umgekehrt stünde ein Stand im Index, den es nicht gibt.
	if err := s.Repo.WriteSnapshot(snap); err != nil {
		return Snapshot{}, err
	}
	if err := putSnapshotTx(ctx, tx, snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// RemovePath entfernt einen Pfad aus einem Stand (I20): Das Manifest wird
// ohne ihn neu geschrieben, die Datei des Stands mit höherer Revision
// ersetzt. Chunks, die danach niemand mehr nutzt, gibt erst das Aufräumen
// frei (B3).
func (s *Store) RemovePath(ctx context.Context, id backup.ID, path string) (manifest.Removed, error) {
	snap, err := s.Repo.ReadSnapshot(id)
	if err != nil {
		return manifest.Removed{}, err
	}
	pr, pw := io.Pipe()
	var st manifest.Removed
	done := make(chan error, 1)
	go func() {
		err := func() error {
			mr, err := manifest.NewReader(s.Open(ctx, snap.Manifest))
			if err != nil {
				return err
			}
			mw, err := manifest.NewWriter(pw, mr.Header())
			if err != nil {
				return err
			}
			if st, err = manifest.RemovePath(mr, mw, path); err != nil {
				return err
			}
			return mw.Close()
		}()
		pw.CloseWithError(err)
		done <- err
	}()
	sess := s.NewSession()
	hashes, _, err := sess.PutStream(ctx, BlobManifest, pr)
	pr.CloseWithError(errors.New("abgebrochen"))
	if werr := <-done; err == nil {
		err = werr
	}
	if err == nil && st.Entries == 0 {
		err = fmt.Errorf("%w: %s", ErrPathNotFound, path)
	}
	if err == nil {
		err = sess.Flush(ctx)
	}
	if err != nil {
		sess.Abort()
		return manifest.Removed{}, err
	}
	snap.Manifest = hashes
	snap.Revision++
	snap.Files -= st.Files
	snap.Size -= st.Bytes
	if err := s.Repo.WriteSnapshot(snap); err != nil {
		return manifest.Removed{}, err
	}
	return st, s.updateSnapshot(ctx, snap)
}

// updateSnapshot schreibt einen geänderten Stand in den Index und berechnet
// die Chunks seines PCs neu.
func (s *Store) updateSnapshot(ctx context.Context, snap Snapshot) error {
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := putSnapshotTx(ctx, tx, snap); err != nil {
		return err
	}
	if err := s.recomputeRefs(ctx, tx, snap.PC); err != nil {
		return err
	}
	return tx.Commit()
}

// RebuildReport sagt, was Rebuild gefunden hat.
type RebuildReport struct {
	Packs, Blobs, Snapshots int
	Deleted                 int         // Stände in der Karenz
	DamagedPacks            []backup.ID // nur bis zur Bruchstelle oder gar nicht lesbar
	DamagedSnapshots        []backup.ID // Datei oder Manifest unlesbar, oder Chunks fehlen
}

// Rebuild baut den Index aus Packs und Ständen neu auf (S12, I2), etwa nach
// einem Restore des Servers. Ein Pack ohne lesbares Verzeichnis wird
// Datensatz für Datensatz gelesen, soweit es geht.
func (s *Store) Rebuild(ctx context.Context) (RebuildReport, error) {
	var rep RebuildReport
	packs, err := s.Repo.ListPacks()
	if err != nil {
		return rep, err
	}
	if err := s.Index.reset(ctx); err != nil {
		return rep, err
	}
	if err := s.rebuildPacks(ctx, packs, &rep); err != nil {
		return rep, err
	}
	snaps, err := s.Repo.ListSnapshots()
	if err != nil {
		return rep, err
	}
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer tx.Rollback()
	if err := s.rebuildSnapshots(ctx, tx, snaps, &rep); err != nil {
		return rep, err
	}
	// Stände in der Karenz: ohne refs, Rückgängig bleibt möglich.
	dels, err := s.Repo.listDeleted()
	if err != nil {
		return rep, err
	}
	live := map[backup.ID]bool{}
	for _, id := range snaps {
		live[id] = true
	}
	for _, f := range dels {
		if live[f.ID] {
			continue
		}
		snap, err := s.Repo.readSnapshotFile(s.Repo.deletedPath(f.ID, f.At), f.ID)
		if err != nil {
			if errors.Is(err, ErrCorrupt) {
				rep.DamagedSnapshots = append(rep.DamagedSnapshots, f.ID)
				continue
			}
			return rep, err
		}
		if err := putDeletedTx(ctx, tx, snap, f.At); err != nil {
			return rep, err
		}
		rep.Deleted++
	}
	return rep, tx.Commit()
}

// rebuildGroup: So viele Packs trägt der Neuaufbau in einem Zug ein.
const rebuildGroup = 256

// scannedPack ist ein Pack, wie ihn der Neuaufbau vorfand.
type scannedPack struct {
	id      backup.ID
	info    PackInfo
	damaged bool // Verzeichnis unlesbar
	skip    bool // schon der Kopf ist zerstört
	err     error
}

func (s *Store) scanForRebuild(id backup.ID) (p scannedPack) {
	p.id = id
	p.info, p.err = s.Repo.ScanPack(id)
	if errors.Is(p.err, ErrCorrupt) {
		p.damaged = true
		if p.info, p.err = s.Repo.scanRecords(id); errors.Is(p.err, ErrCorrupt) {
			// Die Datei bleibt liegen und fehlt im Index; so löscht das
			// Aufräumen sie nicht, und Reconcile trägt sie ein, falls sie wieder
			// lesbar ist.
			p.skip, p.err = true, nil
		}
	}
	if p.err != nil {
		p.err = fmt.Errorf("Pack %s: %w", id, p.err)
	}
	return p
}

// rebuildPacks trägt alle Packs in der Reihenfolge ihrer IDs ein. Mehrere
// Leser holen die Verzeichnisse der nächsten Gruppe, während die vorige
// eingetragen wird.
func (s *Store) rebuildPacks(ctx context.Context, packs []backup.ID, rep *RebuildReport) error {
	rctx, cancel := context.WithCancel(ctx)
	groups := make(chan []scannedPack)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(groups)
		for ids := range slices.Chunk(packs, rebuildGroup) {
			got := make([]scannedPack, len(ids))
			var next atomic.Int64
			var wg sync.WaitGroup
			for range parallel(len(ids)) {
				wg.Go(func() {
					for rctx.Err() == nil {
						i := int(next.Add(1)) - 1
						if i >= len(ids) {
							return
						}
						got[i] = s.scanForRebuild(ids[i])
					}
				})
			}
			wg.Wait()
			// Nach einem Abbruch ist die Gruppe unvollständig.
			if rctx.Err() != nil {
				return
			}
			select {
			case groups <- got:
			case <-rctx.Done():
				return
			}
		}
	}()
	defer func() { cancel(); <-done }()
	for got := range groups {
		if err := s.addRebuilt(ctx, got, rep); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *Store) addRebuilt(ctx context.Context, got []scannedPack, rep *RebuildReport) error {
	tx, err := s.Index.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var blobs []Blob
	for _, p := range got {
		if p.err != nil {
			return p.err
		}
		if p.damaged {
			rep.DamagedPacks = append(rep.DamagedPacks, p.id)
		}
		if p.skip {
			continue
		}
		if err := putPackTx(ctx, tx, p.info); err != nil {
			return err
		}
		blobs = append(blobs, p.info.Blobs...)
		rep.Packs++
		rep.Blobs += len(p.info.Blobs)
	}
	// Nach Hash sortiert trifft SQLite seltener dieselbe Seite neu. Liegt ein
	// Chunk in zwei Packs, gewinnt wie sonst der erste, deshalb stabil.
	slices.SortStableFunc(blobs, func(a, b Blob) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	if err := putBlobsTx(ctx, tx, blobs); err != nil {
		return err
	}
	return tx.Commit()
}

// rebuildSnapshots trägt die Stände und die Chunks ein, die sie nutzen, PC
// für PC. Aus einem nur teilweise lesbaren Manifest zählt, was lesbar war.
func (s *Store) rebuildSnapshots(ctx context.Context, tx *sql.Tx, ids []backup.ID, rep *RebuildReport) error {
	snaps, bad := make([]Snapshot, len(ids)), make([]bool, len(ids))
	byPC := map[backup.ID][]int{}
	var order []backup.ID
	for i, id := range ids {
		snap, err := s.Repo.ReadSnapshot(id)
		if errors.Is(err, ErrCorrupt) {
			bad[i] = true
			continue
		}
		if err != nil {
			return err
		}
		if byPC[snap.PC] == nil {
			order = append(order, snap.PC)
		}
		snaps[i], byPC[snap.PC] = snap, append(byPC[snap.PC], i)
		if err := putSnapshotTx(ctx, tx, snap); err != nil {
			return err
		}
		rep.Snapshots++
	}
	for _, pc := range order {
		if err := s.rebuildRefs(ctx, tx, pc, snaps, byPC[pc], bad); err != nil {
			return err
		}
	}
	for i, id := range ids {
		if bad[i] {
			rep.DamagedSnapshots = append(rep.DamagedSnapshots, id)
		}
	}
	return nil
}

// rebuildRefs trägt ein, welche Chunks der PC in seinen Ständen snaps[idx]
// nutzt. bad[i] meldet einen Stand, der sich nicht ganz lesen ließ oder dem
// Chunks fehlen.
func (s *Store) rebuildRefs(ctx context.Context, tx *sql.Tx, pc backup.ID, snaps []Snapshot, idx []int, bad []bool) error {
	has, err := s.Index.presence(ctx)
	if err != nil {
		return err
	}
	defer has.close()
	var qerr error
	use := func(i int, hs []backup.Hash) {
		for _, h := range hs {
			if qerr != nil {
				return
			}
			var ok bool
			if ok, qerr = has.ok(ctx, h); !ok {
				bad[i] = true
			}
		}
	}
	mans := make([][]backup.Hash, len(idx))
	for k, i := range idx {
		mans[k] = snaps[i].Manifest
		use(i, mans[k])
	}
	err = s.eachManifest(ctx, mans, func(k int, hs []backup.Hash) { use(idx[k], hs) }, func(k int, h manifest.Header, err error) error {
		if i := idx[k]; err != nil || h.Snapshot != snaps[i].ID || h.PC != pc {
			bad[i] = true
		}
		return qerr
	})
	if err := errors.Join(err, qerr); err != nil {
		return err
	}
	var used []backup.Hash
	for h, ok := range has.known {
		if ok {
			used = append(used, h)
		}
	}
	slices.SortFunc(used, func(a, b backup.Hash) int { return bytes.Compare(a[:], b[:]) })
	ins, err := tx.PrepareContext(ctx, `INSERT INTO refs(hash, pc) VALUES(?, ?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, h := range used {
		if _, err := ins.ExecContext(ctx, h[:], pc.String()); err != nil {
			return err
		}
	}
	return nil
}

// Reconcile trägt Packs ein, die auf der Platte liegen, aber im Index
// fehlen, etwa nach einem Absturz zwischen Ablegen und Eintragen. Unlesbare
// überspringt es, sonst hielte ein Pack das ganze Repository auf;
// CheckStructure meldet sie.
func (s *Store) Reconcile(ctx context.Context) ([]backup.ID, error) {
	ids, err := s.Repo.ListPacks()
	if err != nil {
		return nil, err
	}
	rows, err := s.Index.r.QueryContext(ctx, `SELECT id FROM packs`)
	if err != nil {
		return nil, err
	}
	indexed, err := scanIDs(rows)
	if err != nil {
		return nil, err
	}
	have := make(map[backup.ID]bool, len(indexed))
	for _, id := range indexed {
		have[id] = true
	}
	var added []backup.ID
	for _, id := range ids {
		if have[id] {
			continue
		}
		info, err := s.Repo.ScanPack(id)
		if errors.Is(err, ErrCorrupt) {
			continue
		}
		if err != nil {
			return added, err
		}
		if err := s.Index.AddPack(ctx, info); err != nil {
			return added, err
		}
		added = append(added, id)
	}
	return added, nil
}

// Stats liefert die Ersparnis durch Deduplizierung und Kompression.
func (s *Store) Stats(ctx context.Context) (Stats, error) { return s.Index.Stats(ctx) }

// Counts zählt Packs, unverschlüsselte Packs und Chunks.
func (s *Store) Counts(ctx context.Context) (packs, plain, blobs int, err error) {
	return s.Index.Counts(ctx)
}
