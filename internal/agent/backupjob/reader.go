package backupjob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Vorauslesen: Der Durchgang (walker) geht die Ordner weiter durch, während
// mehrere Leser die nächsten Dateien öffnen, zerlegen und hashen. Bei vielen
// kleinen Dateien bestimmt sonst das Öffnen das Tempo, denn der Virenscanner
// prüft jede Datei dabei.
//
// Die Leser fassen nichts vom Lauf an. Ihre Chunks nimmt nur der Durchgang
// ab, in der Reihenfolge der Dateien; Pipeline, Bericht und Fortschritt
// bleiben so ohne Sperren.
const (
	// DefaultReaders: so viele Dateien liest ein Lauf gleichzeitig.
	DefaultReaders = 4
	// readAheadFiles und readAheadBytes begrenzen, was vor der ältesten noch
	// nicht abgenommenen Datei schon angefangen ist, und damit den Speicher.
	readAheadFiles = 64
	readAheadBytes = 32 << 20
	// readChunks: So viele Chunks einer Datei warten höchstens. Der Leser
	// einer großen Datei hält dann an, bis sie an der Reihe ist.
	readChunks = 2
	// maxQueued: So viele Einträge warten höchstens auf eine Datei vor ihnen.
	maxQueued = 4096
)

type readChunk struct {
	h    backup.Hash
	data []byte
}

// readJob ist eine Datei, die ein Leser liest.
type readJob struct {
	it   *item
	src  string
	cost int64 // höchstens so viele Bytes hält sie im Speicher
	// check: Größe und Zeit sind wie im letzten Manifest, prev sind die
	// Chunks von dort.
	check bool
	prev  []backup.Hash

	out chan readChunk // geschlossen am Ende der Datei
	err error          // gültig, sobald out geschlossen ist
}

type readers struct {
	ctx    context.Context
	cancel context.CancelFunc
	fs     FS
	jobs   chan *readJob
	wg     sync.WaitGroup

	// Nur der Durchgang: angefangene Dateien, die älteste zuerst.
	list []*readJob
	cost int64
}

// newReaders startet n Leser. background führt jeden mit niedriger Priorität
// aus (I14). close muss folgen.
func newReaders(ctx context.Context, fs FS, n int, background func(func())) *readers {
	r := &readers{fs: fs, jobs: make(chan *readJob, readAheadFiles)}
	r.ctx, r.cancel = context.WithCancel(ctx)
	for range n {
		r.wg.Go(func() { background(r.work) })
	}
	return r
}

// close bricht offene Dateien ab und wartet, bis alle geschlossen sind:
// Danach gibt der Aufrufer den Snapshot frei.
func (r *readers) close() {
	r.cancel()
	r.wg.Wait()
}

func (r *readers) work() {
	c := chunker.New(nil)
	for {
		select {
		case <-r.ctx.Done():
			return
		case f := <-r.jobs:
			f.err = r.read(c, f)
			close(f.out)
		}
	}
}

func (r *readers) read(c *chunker.Chunker, f *readJob) error {
	h, err := r.fs.Open(f.src)
	if err != nil {
		return err
	}
	defer h.Close()
	c.Reset(h)
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case f.out <- readChunk{h: backup.Sum(b), data: bytes.Clone(b)}:
		case <-r.ctx.Done():
			return r.ctx.Err()
		}
	}
}

// startRead gibt eine Datei, deren Eintrag schon wartet, an die Leser. Ist
// genug voraus gelesen, nimmt es vorher die ältesten ab.
func (w *walker) startRead(f *readJob) error {
	f.cost = min(max(f.it.size, 0), (readChunks+1)*chunker.MaxSize)
	for len(w.rd.list) >= readAheadFiles || len(w.rd.list) > 0 && w.rd.cost+f.cost > readAheadBytes {
		if err := w.finishRead(); err != nil {
			return err
		}
	}
	f.it.open, f.it.e.Chunks, f.it.e.Size = true, nil, 0
	f.out = make(chan readChunk, readChunks)
	w.rd.list = append(w.rd.list, f)
	w.rd.cost += f.cost
	w.rd.jobs <- f // blockiert nie: Platz für readAheadFiles
	return nil
}

// finishRead nimmt die älteste angefangene Datei ab. Ein Leser hat sie immer
// schon oder bekommt sie als Nächstes, denn die Dateien gehen der Reihe nach
// an die Leser.
func (w *walker) finishRead() error {
	f := w.rd.list[0]
	w.rd.list = slices.Delete(w.rd.list, 0, 1)
	w.rd.cost -= f.cost
	for open := true; open; {
		var c readChunk
		select {
		case c, open = <-f.out:
		case <-w.p.ctx.Done():
			return w.p.ctx.Err()
		}
		if !open {
			break
		}
		if err := w.stopped(); err != nil {
			return err
		}
		if err := w.addChunk(f.it, c.h, c.data); err != nil {
			return err
		}
	}
	if err := w.endFile(f.it, f.err); err != nil {
		return err
	}
	if f.check && !f.it.drop && !slices.Equal(f.prev, f.it.e.Chunks) {
		w.rep.ChangedSameTime++
	}
	return nil
}

func (w *walker) finishReads() error {
	for len(w.rd.list) > 0 {
		if err := w.finishRead(); err != nil {
			return err
		}
	}
	return nil
}

// limitQueue hält die Zahl der Einträge klein, die auf eine angefangene Datei
// warten, etwa viele übernommene Dateien hinter einer großen neuen.
func (w *walker) limitQueue() error {
	for len(w.rd.list) > 0 && len(w.p.queue)-w.p.head > maxQueued {
		if err := w.finishRead(); err != nil {
			return err
		}
	}
	return nil
}

// readFile liest eine Datei sofort: Dateien aus dem Speicher und solche,
// deren übernommene Chunks dem Server fehlen.
func (w *walker) readFile(it *item) error {
	it.open = true
	it.e.Chunks, it.e.Size = nil, 0
	f, err := w.open(it)
	if err != nil {
		return w.endFile(it, err)
	}
	defer f.Close()
	c := chunker.New(f)
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return w.endFile(it, nil)
		}
		if err != nil {
			return w.endFile(it, err)
		}
		if err := w.stopped(); err != nil {
			return err
		}
		if err := w.addChunk(it, backup.Sum(b), bytes.Clone(b)); err != nil {
			return err
		}
	}
}

// addChunk hängt einen gelesenen Chunk an die Datei und gibt ihn in die
// Pipeline, die data behält.
func (w *walker) addChunk(it *item, h backup.Hash, data []byte) error {
	it.e.Chunks = append(it.e.Chunks, h)
	it.e.Size += int64(len(data))
	w.doneBytes(it, int64(len(data)))
	return w.p.push(ref{h: h, kind: protocol.BackupChunkData, data: data, it: it})
}

// endFile schließt eine gelesene Datei ab. Ein Lesefehler nimmt sie aus dem
// Manifest und kommt in den Bericht.
func (w *walker) endFile(it *item, err error) error {
	if err != nil {
		if ctxErr := w.p.ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		it.drop = true
		addSkip(&w.rep, Skipped{Path: it.path, Reason: SkipUnreadable, Size: it.e.Size, Detail: err.Error()})
	}
	it.open = false
	w.doneFile(it)
	return w.p.pop()
}
