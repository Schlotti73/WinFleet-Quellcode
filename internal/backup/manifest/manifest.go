// Package manifest beschreibt einen Stand: Pfade, Metadaten und die
// Chunk-Liste jeder Datei.
//
// Format (Version 1): JSON Lines in UTF-8. Die erste Zeile ist der Kopf,
// danach folgt je Eintrag eine Zeile, zuletzt {"end":<Anzahl Einträge>}.
// Hat eine Datei mehr als 4096 Chunks, folgen Zeilen {"id":…,"more":[…]}
// mit je höchstens 4096 weiteren Hashes. Die Einträge stehen in der
// Reihenfolge ihrer IDs, Eltern immer vor ihren Kindern.
//
// Der Agent schreibt das Manifest, der Server prüft es beim Lesen streng
// (unbekannte Felder, Reihenfolge, Verweise, Chunk-Anzahl). Gespeichert wird
// es wie eine Datei: zerlegt mit dem Chunker. Weil die Zeilen eines
// unveränderten Bereichs Byte für Byte gleich bleiben, wird auch das
// Manifest von Stand zu Stand dedupliziert.
//
// Die Eintrags-ID ist die Zahl, die backup.restore nennt (S8). Sie bleibt
// erhalten, wenn ein Pfad entfernt wird (I20); deshalb dürfen IDs Lücken
// haben.
package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
)

// Format ist die Version des Manifests.
const Format = 1

const (
	maxLine       = 1 << 20
	chunksPerLine = 4096
	maxName       = 1024 // Byte UTF-8; NTFS erlaubt 255 UTF-16-Zeichen
	maxLabel      = 64
	maxTarget     = 8192
	maxChunks     = 1 << 22 // je Datei, bei 512 KiB etwa 2 TiB
)

// Kind ist die Art eines Eintrags.
type Kind string

// Arten von Einträgen. Was der Agent nicht liest (Cloud-Platzhalter, EFS,
// unbekannte Reparse-Points), steht nicht im Manifest, sondern im Bericht.
const (
	Volume   Kind = "volume"   // Wurzel eines Volumes, Name ist die Volume-GUID
	Dir      Kind = "dir"      // Ordner
	File     Kind = "file"     // Datei mit Inhalt
	Symlink  Kind = "symlink"  // symbolische Verknüpfung, gesichert, nicht verfolgt
	Junction Kind = "junction" // Junction, gesichert, nicht verfolgt
	Hardlink Kind = "hardlink" // weiterer Name einer schon gesicherten Datei
)

// Header ist die erste Zeile.
type Header struct {
	Format   int       `json:"format"`
	Snapshot backup.ID `json:"snapshot"` // Stand-ID
	PC       backup.ID `json:"pc"`       // Agent-ID
	Created  time.Time `json:"created"`  // Zeitpunkt des Snapshots
}

// Entry ist ein Eintrag.
type Entry struct {
	ID      uint64        `json:"id"`
	Parent  uint64        `json:"parent,omitempty"` // 0 nur bei Volumes
	Kind    Kind          `json:"kind"`
	Name    string        `json:"name"`
	Label   string        `json:"label,omitempty"` // nur Volume, etwa "C:"
	Size    int64         `json:"size,omitempty"`  // nur Datei
	ModTime int64         `json:"mtime,omitempty"` // Unix-Nanosekunden
	Attr    uint32        `json:"attr,omitempty"`  // Windows-Dateiattribute
	FileID  string        `json:"fileid,omitempty"`
	Target  string        `json:"target,omitempty"` // Symlink, Junction
	Link    uint64        `json:"link,omitempty"`   // Hardlink: ID der Datei
	Chunks  []backup.Hash `json:"chunks,omitempty"` // nur Datei
}

// IsContainer meldet Volume und Ordner.
func (e Entry) IsContainer() bool { return e.Kind == Volume || e.Kind == Dir }

type moreLine struct {
	ID   uint64        `json:"id"`
	More []backup.Hash `json:"more"`
}

type endLine struct {
	End uint64 `json:"end"`
}

// rawLine nimmt jede Zeile nach dem Kopf auf.
type rawLine struct {
	Entry
	More []backup.Hash `json:"more,omitempty"`
	End  *uint64       `json:"end,omitempty"`
}

func (h Header) check() error {
	switch {
	case h.Format != Format:
		return fmt.Errorf("Manifest im Format %d, erwartet %d", h.Format, Format)
	case h.Snapshot.IsZero():
		return errors.New("Manifest ohne Stand-ID")
	case h.PC.IsZero():
		return errors.New("Manifest ohne PC")
	case h.Created.IsZero():
		return errors.New("Manifest ohne Zeitpunkt")
	}
	return nil
}

// checker prüft Einträge in der Reihenfolge des Manifests. Er merkt sich
// nur die IDs von Ordnern, Volumes und Dateien, aufsteigend sortiert.
type checker struct {
	last       uint64
	containers []uint64
	files      []uint64
}

func has(ids []uint64, id uint64) bool {
	_, ok := slices.BinarySearch(ids, id)
	return ok
}

func validName(s string, max int) error {
	switch {
	case s == "":
		return errors.New("leerer Name")
	case len(s) > max:
		return fmt.Errorf("Name länger als %d Byte", max)
	case !utf8.ValidString(s):
		return errors.New("Name kein gültiges UTF-8")
	case s == "." || s == "..":
		return fmt.Errorf("Name %q unzulässig", s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' || r == '/' {
			return fmt.Errorf("Name %q mit unzulässigem Zeichen", s)
		}
	}
	return nil
}

func validFileID(s string) bool {
	if len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// chunkRange liefert, wie viele Chunks eine Datei dieser Größe haben kann.
func chunkRange(size int64) (lo, hi int64) {
	if size == 0 {
		return 0, 0
	}
	return (size + chunker.MaxSize - 1) / chunker.MaxSize, size/chunker.MinSize + 1
}

func (c *checker) check(e *Entry) error {
	if e.ID == 0 || e.ID <= c.last {
		return fmt.Errorf("Eintrag %d: IDs müssen aufsteigen (zuletzt %d)", e.ID, c.last)
	}
	fail := func(format string, a ...any) error {
		return fmt.Errorf("Eintrag %d: %s", e.ID, fmt.Sprintf(format, a...))
	}
	if err := validName(e.Name, maxName); err != nil {
		return fail("%v", err)
	}
	if e.FileID != "" && !validFileID(e.FileID) {
		return fail("Datei-ID %q unzulässig", e.FileID)
	}
	if e.Kind == Volume {
		if e.Parent != 0 {
			return fail("Volume mit Elternteil")
		}
		if e.Label != "" {
			if err := validName(e.Label, maxLabel); err != nil {
				return fail("Bezeichnung: %v", err)
			}
		}
	} else {
		if e.Parent == 0 || !has(c.containers, e.Parent) {
			return fail("Elternteil %d ist kein vorheriger Ordner", e.Parent)
		}
		if e.Label != "" {
			return fail("Bezeichnung nur bei Volumes")
		}
	}
	noData := e.Size == 0 && len(e.Chunks) == 0
	switch e.Kind {
	case Volume, Dir:
		if !noData || e.Target != "" || e.Link != 0 {
			return fail("Ordner mit Inhalt, Ziel oder Verweis")
		}
	case File:
		if e.Size < 0 || e.Target != "" || e.Link != 0 {
			return fail("Datei mit negativer Größe, Ziel oder Verweis")
		}
		lo, hi := chunkRange(e.Size)
		if n := int64(len(e.Chunks)); n < lo || n > hi || n > maxChunks {
			return fail("%d Chunks passen nicht zu %d Byte", n, e.Size)
		}
	case Symlink, Junction:
		if !noData || e.Link != 0 {
			return fail("Verknüpfung mit Inhalt oder Verweis")
		}
		if e.Target == "" || len(e.Target) > maxTarget || !utf8.ValidString(e.Target) || strings.ContainsRune(e.Target, 0) {
			return fail("Ziel der Verknüpfung fehlt oder ist unzulässig")
		}
	case Hardlink:
		if !noData || e.Target != "" {
			return fail("Hardlink mit Inhalt oder Ziel")
		}
		if e.Link == 0 || !has(c.files, e.Link) {
			return fail("Hardlink auf %d, keine vorherige Datei", e.Link)
		}
	default:
		return fail("unbekannte Art %q", e.Kind)
	}
	c.last = e.ID
	switch e.Kind {
	case Volume, Dir:
		c.containers = append(c.containers, e.ID)
	case File:
		c.files = append(c.files, e.ID)
	}
	return nil
}

// Writer schreibt ein Manifest. Erst Close schreibt die Endzeile; ein
// Manifest ohne sie gilt als abgeschnitten.
type Writer struct {
	w      *bufio.Writer
	chk    checker
	n      uint64
	closed bool
	err    error
}

// NewWriter schreibt den Kopf.
func NewWriter(w io.Writer, h Header) (*Writer, error) {
	if err := h.check(); err != nil {
		return nil, err
	}
	mw := &Writer{w: bufio.NewWriterSize(w, 64<<10)}
	if err := mw.line(h); err != nil {
		return nil, err
	}
	return mw, nil
}

func (w *Writer) line(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.w.Write(b)
	return err
}

// Add prüft einen Eintrag und schreibt ihn.
func (w *Writer) Add(e Entry) error {
	if w.err != nil {
		return w.err
	}
	if w.closed {
		return errors.New("Manifest schon abgeschlossen")
	}
	if err := w.chk.check(&e); err != nil {
		return err
	}
	rest := e.Chunks
	if len(rest) > chunksPerLine {
		e.Chunks, rest = rest[:chunksPerLine], rest[chunksPerLine:]
	} else {
		rest = nil
	}
	if w.err = w.line(e); w.err != nil {
		return w.err
	}
	for len(rest) > 0 {
		k := min(len(rest), chunksPerLine)
		if w.err = w.line(moreLine{ID: e.ID, More: rest[:k]}); w.err != nil {
			return w.err
		}
		rest = rest[k:]
	}
	w.n++
	return nil
}

// Flush leert den Puffer ohne Endzeile. Ein abgebrochener Lauf hebt so auf,
// was er schon geschrieben hat.
func (w *Writer) Flush() error {
	if w.err == nil {
		w.err = w.w.Flush()
	}
	return w.err
}

// Close schreibt die Endzeile und leert den Puffer. Den Writer darunter
// schließt es nicht.
func (w *Writer) Close() error {
	if w.err != nil {
		return w.err
	}
	if w.closed {
		return nil
	}
	w.closed = true
	if w.err = w.line(endLine{End: w.n}); w.err != nil {
		return w.err
	}
	w.err = w.w.Flush()
	return w.err
}

// Reader liest und prüft ein Manifest.
type Reader struct {
	br   *bufio.Reader
	hdr  Header
	chk  checker
	look *rawLine
	n    uint64
	done bool
	err  error
}

// ErrFormat kennzeichnet ein Manifest, das nicht den Regeln entspricht.
var ErrFormat = errors.New("Manifest ungültig")

func formatErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, a...))
}

// NewReader liest und prüft den Kopf.
func NewReader(r io.Reader) (*Reader, error) {
	mr := &Reader{br: bufio.NewReaderSize(r, maxLine)}
	b, err := mr.readLine()
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mr.hdr); err != nil {
		return nil, formatErr("Kopf: %v", err)
	}
	if err := mr.hdr.check(); err != nil {
		return nil, formatErr("%v", err)
	}
	return mr, nil
}

// Header liefert den Kopf.
func (r *Reader) Header() Header { return r.hdr }

// Count liefert die Zahl der bisher gelesenen Einträge.
func (r *Reader) Count() uint64 { return r.n }

func (r *Reader) readLine() ([]byte, error) {
	b, err := r.br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, formatErr("Zeile länger als %d Byte", maxLine)
	case errors.Is(err, io.EOF):
		return nil, formatErr("abgeschnitten, Endzeile fehlt")
	case err != nil:
		return nil, err
	}
	return b[:len(b)-1], nil
}

func (r *Reader) readRaw() (*rawLine, error) {
	b, err := r.readLine()
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var l rawLine
	if err := dec.Decode(&l); err != nil {
		return nil, formatErr("Zeile nach Eintrag %d: %v", r.chk.last, err)
	}
	if dec.More() {
		return nil, formatErr("Zeile nach Eintrag %d: mehr als ein Wert", r.chk.last)
	}
	// empty: außer ID und Chunks ist kein Feld eines Eintrags gesetzt.
	plain := l.Entry
	plain.ID = 0
	plain.Chunks = nil
	empty := isEmpty(plain)
	switch {
	case l.End != nil && (l.ID != 0 || !empty || l.Chunks != nil || l.More != nil):
		return nil, formatErr("Endzeile mit weiteren Feldern")
	case l.More != nil && (!empty || l.Chunks != nil || len(l.More) == 0 || len(l.More) > chunksPerLine):
		return nil, formatErr("Fortsetzung von %d unzulässig", l.ID)
	}
	return &l, nil
}

func isEmpty(e Entry) bool {
	return e.ID == 0 && e.Parent == 0 && e.Kind == "" && e.Name == "" && e.Label == "" &&
		e.Size == 0 && e.ModTime == 0 && e.Attr == 0 && e.FileID == "" && e.Target == "" &&
		e.Link == 0 && e.Chunks == nil
}

func (r *Reader) fail(err error) (Entry, error) {
	r.err = err
	return Entry{}, err
}

// Next liefert den nächsten geprüften Eintrag, nach der Endzeile io.EOF.
// Ist das Manifest dahinter abgeschnitten oder unlesbar, kommt ein sicher
// vollständiger Eintrag noch an und der Fehler erst beim nächsten Aufruf: Ein
// abgebrochener Lauf soll seine letzte Datei nicht verlieren.
func (r *Reader) Next() (Entry, error) {
	if r.err != nil {
		return Entry{}, r.err
	}
	if r.done {
		return Entry{}, io.EOF
	}
	l := r.look
	r.look = nil
	if l == nil {
		var err error
		if l, err = r.readRaw(); err != nil {
			return r.fail(err)
		}
	}
	if l.End != nil {
		if *l.End != r.n {
			return r.fail(formatErr("Endzeile nennt %d Einträge, gelesen %d", *l.End, r.n))
		}
		if _, err := r.br.ReadByte(); !errors.Is(err, io.EOF) {
			return r.fail(formatErr("Daten nach der Endzeile"))
		}
		r.done = true
		return Entry{}, io.EOF
	}
	if l.More != nil {
		return r.fail(formatErr("Fortsetzung von %d ohne Eintrag davor", l.ID))
	}
	e := l.Entry
	full := len(e.Chunks) == chunksPerLine
	for {
		nl, err := r.readRaw()
		if err != nil {
			if full { // vielleicht fehlen weitere Chunks
				return r.fail(err)
			}
			r.err = err
			break
		}
		if nl.More == nil {
			r.look = nl
			break
		}
		if nl.ID != e.ID || !full {
			return r.fail(formatErr("Fortsetzung von %d an falscher Stelle", nl.ID))
		}
		if len(e.Chunks)+len(nl.More) > maxChunks {
			return r.fail(formatErr("Eintrag %d mit mehr als %d Chunks", e.ID, maxChunks))
		}
		e.Chunks = append(e.Chunks, nl.More...)
		full = len(nl.More) == chunksPerLine
	}
	if err := r.chk.check(&e); err != nil {
		return r.fail(fmt.Errorf("%w: %v", ErrFormat, err))
	}
	r.n++
	return e, nil
}

// Removed zählt, was RemovePath entfernt hat.
type Removed struct {
	Entries int64 // alle Einträge samt Ordnern und Hardlinks
	Files   int64 // Dateien mit Inhalt
	Bytes   int64 // Summe ihrer Größen
}

// SplitPath zerlegt einen Pfad wie C:\Users\anna\Dokumente in seine Teile.
// Der erste Teil ist das Volume, per Bezeichnung (C:) oder Volume-GUID.
func SplitPath(path string) ([]string, error) {
	path = strings.TrimRight(path, `\`)
	parts := strings.Split(path, `\`)
	for _, p := range parts {
		if err := validName(p, maxName); err != nil {
			return nil, fmt.Errorf("Pfad %q: %v", path, err)
		}
	}
	return parts, nil
}

// RemovePath kopiert ein Manifest von r nach w ohne den Pfad und alles
// darunter (I20). Groß- und Kleinschreibung zählen nicht, wie bei NTFS.
// Hardlinks auf entfernte Dateien fallen mit weg. Alle anderen Einträge
// behalten ihre IDs. w wird nicht geschlossen.
func RemovePath(r *Reader, w *Writer, path string) (Removed, error) {
	parts, err := SplitPath(path)
	if err != nil {
		return Removed{}, err
	}
	var st Removed
	partial := map[uint64]int{} // Ordner auf dem Weg zum Pfad: Zahl passender Teile
	removed := map[uint64]bool{}
	for {
		e, err := r.Next()
		if errors.Is(err, io.EOF) {
			return st, nil
		}
		if err != nil {
			return st, err
		}
		drop := removed[e.Parent] || e.Kind == Hardlink && removed[e.Link]
		if !drop {
			k := -1
			if e.Kind == Volume {
				if strings.EqualFold(e.Name, parts[0]) || e.Label != "" && strings.EqualFold(e.Label, parts[0]) {
					k = 1
				}
			} else if pk, ok := partial[e.Parent]; ok && strings.EqualFold(e.Name, parts[pk]) {
				k = pk + 1
			}
			switch {
			case k == len(parts):
				drop = true
			case k > 0 && e.IsContainer():
				partial[e.ID] = k
			}
		}
		if !drop {
			if err := w.Add(e); err != nil {
				return st, err
			}
			continue
		}
		st.Entries++
		if e.IsContainer() || e.Kind == File {
			removed[e.ID] = true
		}
		if e.Kind == File {
			st.Files++
			st.Bytes += e.Size
		}
	}
}
