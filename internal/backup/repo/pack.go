package repo

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
)

// Aufbau eines Packs:
//
//	Kopf (48 Byte):   "WFPACK" 0x00 0x01, Flags (Bit 0: verschlüsselt),
//	                  7 Byte frei (0), ID des Repositorys, ID des Packs
//	Datensätze:       je Länge (uint32) und Inhalt. Inhalt im Klartext:
//	                  Typ, Kompression, Rohgröße (uint32), Hash (32 Byte),
//	                  Nutzdaten. Verschlüsselt: AES-256-GCM über diesen
//	                  Inhalt, Nonce = Nummer des Datensatzes, Kopf als
//	                  zusätzliche Daten.
//	Verzeichnis:      Länge und Inhalt wie ein Datensatz, Nonce 2^64-1.
//	                  Anzahl (uint32), je Eintrag Typ, Nummer, Offset,
//	                  Länge, Rohgröße und Hash. Unverschlüsselt folgt
//	                  SHA-256 über Kopf und Verzeichnis.
//	Fuß (16 Byte):    Offset des Verzeichnisses (uint64), "WFPKEND" 0x01
//
// Jeder Pack hat einen eigenen Schlüssel (crypt.go). Die Nummer in der
// Nonce macht vertauschte Datensätze erkennbar, das Verzeichnis
// abgeschnittene Packs. Fehlt es, lassen sich die Datensätze bis zur
// Bruchstelle trotzdem der Reihe nach lesen (scanRecords).
const (
	packMagic     = "WFPACK\x00\x01"
	packEndMagic  = "WFPKEND\x01"
	packHeaderLen = 8 + 1 + 7 + 16 + 16
	footerLen     = 8 + 8
	recHeadLen    = 1 + 1 + 4 + 32
	dirEntryLen   = 1 + 4 + 8 + 4 + 4 + 32
	gcmOverhead   = 16
	maxRecord     = recHeadLen + chunker.MaxSize + gcmOverhead
	maxBlobs      = 1 << 16
	dirNonce      = ^uint64(0)
	flagEncrypted = 1

	// TargetPackSize: Packs „von einigen MB“. Ein Pack wird abgeschlossen,
	// sobald er diese Größe erreicht.
	TargetPackSize = 16 << 20
)

// BlobType unterscheidet Dateiinhalt und Manifeste, nur für Statistik und
// Prüfung; gespeichert werden beide gleich.
type BlobType uint8

// Arten von Blobs.
const (
	BlobData     BlobType = 1
	BlobManifest BlobType = 2
)

const (
	compNone uint8 = 0
	compZstd uint8 = 1
)

// Blob beschreibt, wo ein Chunk liegt.
type Blob struct {
	Hash    backup.Hash
	Type    BlobType
	Pack    backup.ID
	Index   uint32 // Nummer im Pack, Teil der Nonce
	Offset  int64  // Beginn des Datensatzes samt Längenfeld
	Length  uint32 // Länge auf der Platte samt Längenfeld: „gespeichert“
	RawSize uint32 // Größe vor zstd
}

// PackInfo beschreibt einen Pack.
type PackInfo struct {
	ID        backup.ID
	Size      int64
	Encrypted bool
	Blobs     []Blob
}

var (
	zenc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	zdec, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecoderMaxMemory(chunker.MaxSize))
)

func (r *Repo) packPath(id backup.ID) string {
	s := id.String()
	return filepath.Join(r.root, "packs", s[:2], s+".pack")
}

func packHeader(flags byte, repoID, packID backup.ID) []byte {
	h := make([]byte, 0, packHeaderLen)
	h = append(h, packMagic...)
	h = append(h, flags)
	h = append(h, make([]byte, 7)...)
	h = append(h, repoID[:]...)
	return append(h, packID[:]...)
}

func (r *Repo) packAEAD(encrypted bool, id backup.ID) (cipher.AEAD, error) {
	if !encrypted {
		return nil, nil
	}
	if r.keys == nil {
		return nil, ErrNoKey
	}
	return r.keys.aead(labelPack, id), nil
}

// PackWriter schreibt einen neuen Pack nach tmp/. Erst Finish legt ihn
// unter packs/ ab.
type PackWriter struct {
	r    *Repo
	f    *os.File
	bw   *bufio.Writer
	tmp  string
	head []byte
	aead cipher.AEAD
	info PackInfo
	err  error
}

// NewPack beginnt einen Pack, verschlüsselt nach r.Encrypt.
func (r *Repo) NewPack() (*PackWriter, error) {
	if r.Encrypt && r.keys == nil {
		return nil, ErrNoKey
	}
	id, err := backup.NewID()
	if err != nil {
		return nil, err
	}
	var flags byte
	if r.Encrypt {
		flags = flagEncrypted
	}
	a, err := r.packAEAD(r.Encrypt, id)
	if err != nil {
		return nil, err
	}
	tmp := filepath.Join(r.root, "tmp", id.String()+".pack.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	w := &PackWriter{r: r, f: f, bw: bufio.NewWriterSize(f, 1<<20), tmp: tmp,
		head: packHeader(flags, r.cfg.ID, id), aead: a,
		info: PackInfo{ID: id, Encrypted: r.Encrypt}}
	w.write(w.head)
	return w, w.err
}

func (w *PackWriter) write(b []byte) {
	if w.err != nil {
		return
	}
	_, w.err = w.bw.Write(b)
	w.info.Size += int64(len(b))
}

func (w *PackWriter) writeRecord(plain []byte, nonce uint64) {
	rec := plain
	if w.aead != nil {
		rec = w.aead.Seal(nil, counterNonce(nonce), plain, w.head)
	}
	w.write(binary.BigEndian.AppendUint32(nil, uint32(len(rec))))
	w.write(rec)
}

// Size liefert die bisherige Größe.
func (w *PackWriter) Size() int64 { return w.info.Size }

// Len liefert die Zahl der Blobs.
func (w *PackWriter) Len() int { return len(w.info.Blobs) }

// Add komprimiert und schreibt einen Chunk. Den Hash prüft der Aufrufer.
func (w *PackWriter) Add(t BlobType, h backup.Hash, raw []byte) (Blob, error) {
	if w.err != nil {
		return Blob{}, w.err
	}
	if len(raw) > chunker.MaxSize {
		return Blob{}, fmt.Errorf("Chunk mit %d Byte größer als %d", len(raw), chunker.MaxSize)
	}
	if len(w.info.Blobs) >= maxBlobs {
		return Blob{}, errors.New("Pack voll")
	}
	payload, comp := raw, compNone
	if z := zenc.EncodeAll(raw, make([]byte, 0, len(raw))); len(z) < len(raw) {
		payload, comp = z, compZstd
	}
	plain := make([]byte, 0, recHeadLen+len(payload))
	plain = append(plain, byte(t), comp)
	plain = binary.BigEndian.AppendUint32(plain, uint32(len(raw)))
	plain = append(plain, h[:]...)
	plain = append(plain, payload...)
	b := Blob{Hash: h, Type: t, Pack: w.info.ID, Index: uint32(len(w.info.Blobs)), Offset: w.info.Size, RawSize: uint32(len(raw))}
	w.writeRecord(plain, uint64(b.Index))
	b.Length = uint32(w.info.Size - b.Offset)
	if w.err != nil {
		return Blob{}, w.err
	}
	w.info.Blobs = append(w.info.Blobs, b)
	return b, nil
}

// packOverhead ist, was ein Pack mit n Datensätzen außer den Datensätzen
// enthält: Kopf, Verzeichnis samt Längenfeld und Prüfsumme oder GCM-Tag,
// Fuß.
func packOverhead(n int, encrypted bool) int64 {
	tail := int64(sha256.Size)
	if encrypted {
		tail = gcmOverhead
	}
	return packHeaderLen + 4 + 4 + int64(n)*dirEntryLen + tail + footerLen
}

func encodeDir(blobs []Blob) []byte {
	d := make([]byte, 0, 4+len(blobs)*dirEntryLen+sha256.Size)
	d = binary.BigEndian.AppendUint32(d, uint32(len(blobs)))
	for _, b := range blobs {
		d = append(d, byte(b.Type))
		d = binary.BigEndian.AppendUint32(d, b.Index)
		d = binary.BigEndian.AppendUint64(d, uint64(b.Offset))
		d = binary.BigEndian.AppendUint32(d, b.Length)
		d = binary.BigEndian.AppendUint32(d, b.RawSize)
		d = append(d, b.Hash[:]...)
	}
	return d
}

// Finish schreibt Verzeichnis und Fuß, sichert die Datei mit fsync und legt
// sie unter packs/ ab. Erst danach gilt der Pack als gespeichert (S3).
func (w *PackWriter) Finish() (PackInfo, error) {
	dirOff := w.info.Size
	dir := encodeDir(w.info.Blobs)
	if w.aead == nil {
		sum := sha256.Sum256(append(slices.Clone(w.head), dir...))
		dir = append(dir, sum[:]...)
	}
	w.writeRecord(dir, dirNonce)
	w.write(binary.BigEndian.AppendUint64(nil, uint64(dirOff)))
	w.write([]byte(packEndMagic))
	if w.err == nil {
		w.err = w.bw.Flush()
	}
	if w.err == nil {
		w.err = w.f.Sync()
	}
	if err := w.f.Close(); w.err == nil {
		w.err = err
	}
	dst := w.r.packPath(w.info.ID)
	if w.err == nil {
		w.err = os.MkdirAll(filepath.Dir(dst), 0o700)
	}
	if w.err == nil {
		w.err = os.Rename(w.tmp, dst)
	}
	if w.err != nil {
		os.Remove(w.tmp)
		return PackInfo{}, w.err
	}
	return w.info, nil
}

// Abort verwirft den Pack.
func (w *PackWriter) Abort() {
	w.f.Close()
	os.Remove(w.tmp)
	if w.err == nil {
		w.err = errors.New("Pack verworfen")
	}
}

// packFile ist ein zum Lesen geöffneter Pack.
type packFile struct {
	f    *os.File
	id   backup.ID
	size int64
	head []byte
	aead cipher.AEAD
	enc  bool
}

func (r *Repo) openPack(id backup.ID) (*packFile, error) {
	f, err := os.Open(r.packPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("Pack %s: %w", id, ErrNotFound)
		}
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	head := make([]byte, packHeaderLen)
	if _, err := f.ReadAt(head, 0); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: Pack %s ohne Kopf", ErrCorrupt, id)
	}
	flags := head[8]
	switch {
	case string(head[:8]) != packMagic || flags&^flagEncrypted != 0 || !bytes.Equal(head[9:16], make([]byte, 7)):
		f.Close()
		return nil, fmt.Errorf("%w: Pack %s mit unbekanntem Kopf", ErrCorrupt, id)
	case !bytes.Equal(head[16:32], r.cfg.ID[:]) || !bytes.Equal(head[32:48], id[:]):
		f.Close()
		return nil, fmt.Errorf("%w: Pack %s gehört nicht hierher", ErrCorrupt, id)
	}
	enc := flags&flagEncrypted != 0
	a, err := r.packAEAD(enc, id)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &packFile{f: f, id: id, size: st.Size(), head: head, aead: a, enc: enc}, nil
}

func (p *packFile) Close() error { return p.f.Close() }

// readRecord liest den Datensatz an off und liefert seinen Inhalt im
// Klartext und seine Länge auf der Platte.
func (p *packFile) readRecord(off int64, nonce uint64, limit int) ([]byte, int64, error) {
	var l [4]byte
	if off+4 > p.size {
		return nil, 0, io.ErrUnexpectedEOF
	}
	if _, err := p.f.ReadAt(l[:], off); err != nil {
		return nil, 0, err
	}
	n := int64(binary.BigEndian.Uint32(l[:]))
	if n > int64(limit) || off+4+n > p.size {
		return nil, 0, io.ErrUnexpectedEOF
	}
	rec := make([]byte, n)
	if _, err := p.f.ReadAt(rec, off+4); err != nil {
		return nil, 0, err
	}
	if p.aead != nil {
		plain, err := p.aead.Open(rec[:0], counterNonce(nonce), rec, p.head)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: Pack %s, Datensatz bei %d lässt sich nicht entschlüsseln", ErrCorrupt, p.id, off)
		}
		rec = plain
	}
	return rec, 4 + n, nil
}

// decodeBlob prüft einen Datensatz vollständig: Typ, Entpacken, Größe und
// Hash.
func decodeBlob(plain []byte, id backup.ID) (BlobType, backup.Hash, []byte, error) {
	bad := func(what string) (BlobType, backup.Hash, []byte, error) {
		return 0, backup.Hash{}, nil, fmt.Errorf("%w: Pack %s: %s", ErrCorrupt, id, what)
	}
	if len(plain) < recHeadLen {
		return bad("Datensatz zu kurz")
	}
	t, comp := BlobType(plain[0]), plain[1]
	rawSize := binary.BigEndian.Uint32(plain[2:])
	h := backup.Hash(plain[6:38])
	payload := plain[recHeadLen:]
	if t != BlobData && t != BlobManifest {
		return bad(fmt.Sprintf("unbekannter Typ %d", t))
	}
	if rawSize > chunker.MaxSize {
		return bad("Rohgröße zu groß")
	}
	var raw []byte
	switch comp {
	case compNone:
		raw = payload
	case compZstd:
		var err error
		if raw, err = zdec.DecodeAll(payload, make([]byte, 0, rawSize)); err != nil {
			return bad("zstd: " + err.Error())
		}
	default:
		return bad(fmt.Sprintf("unbekannte Kompression %d", comp))
	}
	if uint32(len(raw)) != rawSize {
		return bad("Größe nach dem Entpacken falsch")
	}
	if backup.Sum(raw) != h {
		return 0, backup.Hash{}, nil, fmt.Errorf("%w: Pack %s, Chunk %s", ErrHashMismatch, id, h)
	}
	return t, h, raw, nil
}

// ReadBlob liest und prüft einen Chunk.
func (r *Repo) ReadBlob(b Blob) ([]byte, error) {
	p, err := r.openPack(b.Pack)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	plain, n, err := p.readRecord(b.Offset, uint64(b.Index), maxRecord)
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: Pack %s, Datensatz bei %d fehlt", ErrCorrupt, b.Pack, b.Offset)
		}
		return nil, err
	}
	if n != int64(b.Length) {
		return nil, fmt.Errorf("%w: Pack %s, Länge bei %d", ErrCorrupt, b.Pack, b.Offset)
	}
	_, h, raw, err := decodeBlob(plain, b.Pack)
	if err != nil {
		return nil, err
	}
	if h != b.Hash {
		return nil, fmt.Errorf("%w: Pack %s bei %d enthält %s statt %s", ErrHashMismatch, b.Pack, b.Offset, h, b.Hash)
	}
	return raw, nil
}

// ScanPack liest das Verzeichnis eines Packs. Die Chunks selbst prüft es
// nicht; das tut die wöchentliche Stichprobe (S11).
func (r *Repo) ScanPack(id backup.ID) (PackInfo, error) {
	p, err := r.openPack(id)
	if err != nil {
		return PackInfo{}, err
	}
	defer p.Close()
	bad := func(what string) (PackInfo, error) {
		return PackInfo{}, fmt.Errorf("%w: Pack %s: %s", ErrCorrupt, id, what)
	}
	if p.size < packHeaderLen+footerLen {
		return bad("zu kurz")
	}
	foot := make([]byte, footerLen)
	if _, err := p.f.ReadAt(foot, p.size-footerLen); err != nil {
		return PackInfo{}, err
	}
	if string(foot[8:]) != packEndMagic {
		return bad("Fuß fehlt, Pack unvollständig")
	}
	dirOff := int64(binary.BigEndian.Uint64(foot))
	if dirOff < packHeaderLen || dirOff > p.size-footerLen {
		return bad("Verzeichnis außerhalb")
	}
	dir, n, err := p.readRecord(dirOff, dirNonce, 4+maxBlobs*dirEntryLen+sha256.Size+gcmOverhead)
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return bad("Verzeichnis abgeschnitten")
		}
		return PackInfo{}, err
	}
	if dirOff+n != p.size-footerLen {
		return bad("Verzeichnis und Fuß passen nicht zusammen")
	}
	if !p.enc {
		if len(dir) < sha256.Size {
			return bad("Verzeichnis zu kurz")
		}
		body := dir[:len(dir)-sha256.Size]
		if sum := sha256.Sum256(append(slices.Clone(p.head), body...)); !bytes.Equal(sum[:], dir[len(body):]) {
			return bad("Prüfsumme des Verzeichnisses falsch")
		}
		dir = body
	}
	if len(dir) < 4 {
		return bad("Verzeichnis zu kurz")
	}
	count := int(binary.BigEndian.Uint32(dir))
	if count > maxBlobs || len(dir) != 4+count*dirEntryLen {
		return bad("Verzeichnis mit falscher Länge")
	}
	info := PackInfo{ID: id, Size: p.size, Encrypted: p.enc, Blobs: make([]Blob, 0, count)}
	next := int64(packHeaderLen)
	for i := range count {
		e := dir[4+i*dirEntryLen:]
		b := Blob{Type: BlobType(e[0]), Index: binary.BigEndian.Uint32(e[1:]), Offset: int64(binary.BigEndian.Uint64(e[5:])),
			Length: binary.BigEndian.Uint32(e[13:]), RawSize: binary.BigEndian.Uint32(e[17:]), Hash: backup.Hash(e[21:53]), Pack: id}
		// Datensätze liegen lückenlos hintereinander, in der Reihenfolge
		// ihrer Nummern.
		if b.Index != uint32(i) || b.Offset != next || b.Length < 4+recHeadLen || int64(b.Length) > 4+maxRecord ||
			b.RawSize > chunker.MaxSize || (b.Type != BlobData && b.Type != BlobManifest) {
			return bad(fmt.Sprintf("Eintrag %d im Verzeichnis unzulässig", i))
		}
		next += int64(b.Length)
		info.Blobs = append(info.Blobs, b)
	}
	if next != dirOff {
		return bad("Verzeichnis deckt die Datensätze nicht ab")
	}
	return info, nil
}

// scanRecords liest einen Pack ohne Verzeichnis Datensatz für Datensatz und
// prüft jeden vollständig. Es hört an der ersten Bruchstelle auf und liefert,
// was bis dahin lesbar war.
func (r *Repo) scanRecords(id backup.ID) (PackInfo, error) {
	p, err := r.openPack(id)
	if err != nil {
		return PackInfo{}, err
	}
	defer p.Close()
	info := PackInfo{ID: id, Size: p.size, Encrypted: p.enc}
	off := int64(packHeaderLen)
	for i := uint32(0); i < maxBlobs; i++ {
		plain, n, err := p.readRecord(off, uint64(i), maxRecord)
		if err != nil {
			break
		}
		t, h, raw, err := decodeBlob(plain, id)
		if err != nil {
			break
		}
		info.Blobs = append(info.Blobs, Blob{Hash: h, Type: t, Pack: id, Index: i, Offset: off, Length: uint32(n), RawSize: uint32(len(raw))})
		off += n
	}
	return info, nil
}

// ListPacks liefert die IDs aller abgelegten Packs, sortiert.
func (r *Repo) ListPacks() ([]backup.ID, error) {
	var out []backup.ID
	dirs, err := os.ReadDir(filepath.Join(r.root, "packs"))
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(r.root, "packs", d.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			name, ok := strings.CutSuffix(f.Name(), ".pack")
			if !ok {
				continue
			}
			id, err := backup.ParseID(name)
			if err != nil || !strings.HasPrefix(name, d.Name()) {
				continue
			}
			out = append(out, id)
		}
	}
	slices.SortFunc(out, func(a, b backup.ID) int { return bytes.Compare(a[:], b[:]) })
	return out, nil
}
