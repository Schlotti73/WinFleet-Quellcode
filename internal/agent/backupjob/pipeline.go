package backupjob

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Server ist der Upload-Weg (S7), umgesetzt von client.Client.
type Server interface {
	BackupHave(ctx context.Context, run string, hashes []string) ([]int, error)
	BackupPack(ctx context.Context, run string, pack []byte) (protocol.BackupPackResponse, error)
	BackupCommit(ctx context.Context, run string, req protocol.BackupCommitRequest) (protocol.BackupCommitResponse, error)
}

// item ist ein Eintrag des Manifests, der auf seine Chunks wartet. Einträge
// werden in der Reihenfolge ihrer IDs geschrieben, sobald alle ihre Chunks
// beim Server sind.
type item struct {
	e    manifest.Entry
	path string // nur bei Dateien, für Bericht und erneutes Lesen
	src  string // Pfad zum Lesen im Snapshot
	mem  []byte // Inhalt aus dem Speicher statt src
	// watch ist der Schlüssel in walker.watch, leer ohne Beobachtung.
	watch string
	// open: wird noch gelesen; wait: Chunks in Puffern, die der Server
	// noch nicht bestätigt hat; gen: Stand nach erneutem Lesen.
	open     bool
	wait     int
	gen      int
	drop     bool  // nicht lesbar, fehlt im Manifest
	reused   bool  // Chunks aus dem letzten Manifest übernommen
	reread   bool  // übernommene Chunks fehlten, wird neu gelesen
	uploaded int64 // neu hochgeladene Bytes
	// Für den Fortschritt: Größe laut Ordner, davon schon gezählt, fertig.
	size, counted int64
	done          bool
}

type ref struct {
	h    backup.Hash
	kind byte
	data []byte // nil bei übernommenen Chunks
	it   *item
	gen  int
}

// pipeline sammelt Chunks bis zu einem Pack, gleicht sie mit den eigenen
// Chunks auf dem Server ab und lädt die fehlenden hoch.
//
// Abgleich und Upload laufen neben dem Durchgang (upload): Während ein Pack
// unterwegs ist, füllt sich der nächste. Mehr als einer ist nie unterwegs,
// denn der Server nimmt je Lauf nur eine Anfrage zugleich an, und der nächste
// Abgleich soll die Chunks des vorigen Packs schon kennen. Einträge, Bericht
// und Puffer ändert nur der Durchgang, wenn er das Ergebnis abnimmt (settled).
type pipeline struct {
	ctx    context.Context
	cancel context.CancelFunc
	srv    Server
	run    string
	buf    []ref
	bytes  int

	batches chan []ref
	results chan batchResult
	stopped chan struct{} // geschlossen, wenn der Upload endet
	busy    bool          // ein Pack ist unterwegs
	err     error         // erster Fehler des Uploads, danach geht nichts mehr

	queue  []*item
	head   int
	reread []*item

	emit func(*item) error // schreibt einen fertigen Eintrag
	rep  *Report

	// Bandbreite (S7): limit Bytes je Sekunde, 0 ohne Grenze.
	limit int64
	start time.Time
	now   func() time.Time
}

// batchResult ist das Ergebnis eines Puffers.
type batchResult struct {
	refs    []ref
	need    map[backup.Hash]bool // fehlten dem Server
	sent    map[backup.Hash]int  // hochgeladen, mit Position in refs
	payload int64
	resp    protocol.BackupPackResponse
	err     error
}

// newPipeline startet den Upload; close muss folgen.
func newPipeline(ctx context.Context, srv Server, run string, limit int64, now func() time.Time, background func(func())) *pipeline {
	p := &pipeline{srv: srv, run: run, limit: limit, start: now(), now: now,
		batches: make(chan []ref, 1), results: make(chan batchResult, 1), stopped: make(chan struct{})}
	p.ctx, p.cancel = context.WithCancel(ctx)
	go func() {
		defer close(p.stopped)
		background(p.upload)
	}()
	return p
}

// close bricht einen laufenden Upload ab und wartet auf sein Ende.
func (p *pipeline) close() {
	p.cancel()
	close(p.batches)
	<-p.stopped
}

// upload arbeitet Puffer ab, bis close kommt. Es liest nur Felder, die sich
// nach newPipeline nicht mehr ändern, und von den Einträgen nichts.
func (p *pipeline) upload() {
	var uploaded int64
	for refs := range p.batches {
		r := p.send(refs, uploaded)
		uploaded += r.payload
		p.results <- r // blockiert nie: höchstens ein Puffer unterwegs
	}
}

// send gleicht einen Puffer ab und lädt die fehlenden Chunks als einen Pack
// hoch.
func (p *pipeline) send(refs []ref, uploaded int64) batchResult {
	r := batchResult{refs: refs, need: map[backup.Hash]bool{}, sent: map[backup.Hash]int{}}
	var uniq []backup.Hash
	seen := make(map[backup.Hash]bool, len(refs))
	for _, x := range refs {
		if !seen[x.h] {
			seen[x.h] = true
			uniq = append(uniq, x.h)
		}
	}
	hexes := make([]string, len(uniq))
	for i, h := range uniq {
		hexes[i] = h.String()
	}
	missing, err := p.srv.BackupHave(p.ctx, p.run, hexes)
	if err != nil {
		r.err = fmt.Errorf("Abgleich: %w", err)
		return r
	}
	for _, i := range missing {
		r.need[uniq[i]] = true
	}
	var body bytes.Buffer
	var payload int64
	for i, x := range refs {
		if _, ok := r.sent[x.h]; ok || !r.need[x.h] || x.data == nil {
			continue
		}
		if err := protocol.WriteBackupChunk(&body, protocol.BackupChunk{Kind: x.kind, Hash: x.h, Data: x.data}); err != nil {
			r.err = err
			return r
		}
		r.sent[x.h] = i
		payload += int64(len(x.data))
	}
	if body.Len() == 0 {
		return r
	}
	if err := p.throttle(uploaded + payload); err != nil {
		r.err = err
		return r
	}
	if r.resp, err = p.srv.BackupPack(p.ctx, p.run, body.Bytes()); err != nil {
		r.err = fmt.Errorf("Upload: %w", err)
		return r
	}
	r.payload = payload
	return r
}

// throttle wartet, bis insgesamt total Bytes in die Bandbreite passen.
func (p *pipeline) throttle(total int64) error {
	if p.limit <= 0 {
		return nil
	}
	due := p.start.Add(time.Duration(float64(total) / float64(p.limit) * float64(time.Second)))
	wait := due.Sub(p.now())
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-p.ctx.Done():
		return p.ctx.Err()
	case <-t.C:
		return nil
	}
}

func (p *pipeline) enqueue(it *item) error {
	p.queue = append(p.queue, it)
	return p.pop()
}

// push nimmt einen Chunk auf und gibt den Puffer vorher ab, wenn er voll ist.
func (p *pipeline) push(r ref) error {
	if err := p.poll(); err != nil {
		return err
	}
	if len(p.buf) >= protocol.MaxBackupHave || len(p.buf) >= protocol.MaxBackupPackChunks ||
		p.bytes+len(r.data) > protocol.MaxBackupPackBytes {
		if err := p.submit(); err != nil {
			return err
		}
	}
	if r.it != nil {
		r.gen = r.it.gen
		r.it.wait++
	}
	p.buf = append(p.buf, r)
	p.bytes += len(r.data)
	return nil
}

// submit gibt den Puffer an den Upload, sobald der vorige fertig ist. Mit
// Bandbreitengrenze wartet es auch auf diesen: Schneller ginge es ohnehin
// nicht, und beim Anhalten bliebe sonst doppelt so viel zu senden.
func (p *pipeline) submit() error {
	if err := p.finish(); err != nil {
		return err
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if len(p.buf) == 0 {
		return nil
	}
	p.batches <- p.buf // blockiert nie: Es ist keiner unterwegs
	p.busy = true
	p.buf, p.bytes = make([]ref, 0, len(p.buf)), 0
	if p.limit > 0 {
		return p.finish()
	}
	return nil
}

// poll nimmt ein fertiges Ergebnis ab, ohne zu warten.
func (p *pipeline) poll() error {
	if p.busy {
		select {
		case r := <-p.results:
			return p.settled(r)
		default:
		}
	}
	return p.err
}

// finish wartet auf den Pack, der unterwegs ist.
func (p *pipeline) finish() error {
	if p.busy {
		return p.settled(<-p.results)
	}
	return p.err
}

// flush lädt alles Gesammelte hoch und wartet darauf.
func (p *pipeline) flush() error {
	if err := p.submit(); err != nil {
		return err
	}
	return p.finish()
}

// settled trägt das Ergebnis eines Puffers ein. Fehlen übernommene Chunks,
// für die der Lauf keine Daten hat, wird die Datei neu gelesen (settle).
func (p *pipeline) settled(b batchResult) error {
	p.busy = false
	if b.err != nil {
		p.err = b.err
		return p.err
	}
	for _, i := range b.sent {
		if r := b.refs[i]; r.it != nil {
			r.it.uploaded += int64(len(r.data))
		}
	}
	for _, r := range b.refs {
		if _, sent := b.sent[r.h]; sent || !b.need[r.h] || r.it == nil || r.it.reread || r.gen != r.it.gen {
			continue
		}
		it := r.it
		it.reread, it.open, it.wait = true, true, 0
		it.gen++
		it.e.Chunks, it.e.Size = nil, 0
		p.reread = append(p.reread, it)
	}
	if b.payload > 0 {
		p.rep.Uploaded += b.payload
		p.rep.UploadedChunks += int64(b.resp.Chunks)
		p.rep.Stored += int64(b.resp.Stored)
		p.rep.Packs++
	}
	for _, r := range b.refs {
		if r.it != nil && r.gen == r.it.gen {
			r.it.wait--
		}
	}
	return p.pop()
}

// pop schreibt fertige Einträge in der Reihenfolge der IDs.
func (p *pipeline) pop() error {
	for p.head < len(p.queue) {
		it := p.queue[p.head]
		if it.open || it.wait > 0 {
			break
		}
		if err := p.emit(it); err != nil {
			return err
		}
		p.queue[p.head] = nil
		p.head++
	}
	if p.head > 1024 && p.head*2 > len(p.queue) {
		p.queue = append(p.queue[:0], p.queue[p.head:]...)
		p.head = 0
	}
	return nil
}
