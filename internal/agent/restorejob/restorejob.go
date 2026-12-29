// Package restorejob führt backup.restore aus (S8, B5): Es schreibt einen
// Eintrag eines Stands mit allem darunter nach
// C:\WinFleet-Wiederherstellung\<Stand> (Modus ordner) oder an den alten Ort
// (Modus original, siehe original.go) und überschreibt dabei nichts.
//
// Der Agent vertraut dem Server auch hier nicht: Die Liste liest er so
// streng wie jedes Manifest, jeden Chunk prüft er gegen seinen Hash, und
// Namen aus der Liste ergeben nie einen Pfad außerhalb des Zielordners.
//
// Ein erneuter Auftrag für denselben Eintrag setzt fort: Was mit gleichem
// Inhalt schon da ist, bleibt und wird nicht neu geladen.
package restorejob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// FolderName ist der Zielordner im Systemlaufwerk.
const FolderName = "WinFleet-Wiederherstellung"

// Vorgaben.
const (
	// DefaultReserve bleibt auf dem Laufwerk mindestens frei.
	DefaultReserve = 2 << 30
	// DefaultGiveUp: So lange versucht der Agent eine Anfrage, etwa während
	// einer Wartung des Repositorys oder ohne Verbindung.
	DefaultGiveUp = time.Hour
	// maxSeen begrenzt das Gedächtnis für schon geladene Chunks.
	maxSeen = 2_000_000
	// workName liegt im Zielordner und nimmt Liste und angefangene Datei
	// auf. Stände heißen immer aus 32 Hex-Zeichen, der Name stört also nie.
	workName = ".arbeit"
)

// Source ist der Weg zum Server (client.Client).
type Source interface {
	RestoreList(ctx context.Context, job string, w io.Writer) error
	RestoreChunk(ctx context.Context, job, hash string) ([]byte, error)
}

// Runner schreibt zurück. Es läuft immer nur ein Auftrag zugleich; dafür
// sorgt die Warteschlange.
type Runner struct {
	Source Source
	Root   string // Zielordner, C:\WinFleet-Wiederherstellung
	// ClaimRoot legt Root geschützt an oder prüft einen vorhandenen
	// (secure.Policy.ClaimDir): In C:\ darf jeder Nutzer Ordner anlegen.
	ClaimRoot func(path string) error
	Free      func(path string) (uint64, error)
	Log       *slog.Logger
	Reserve   uint64
	GiveUp    time.Duration
	// Home sind die Angaben für den Modus original; nil: nur ordner.
	Home *Home
	// Wait wartet zwischen zwei Versuchen; Tests ersetzen es.
	Wait func(ctx context.Context, d time.Duration) error
}

// Error ist ein Abbruch mit einem Code aus protocol.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(code, format string, a ...any) error { return &Error{code, fmt.Errorf(format, a...)} }

// errFile: Nur diese Datei scheitert, der Rest geht weiter.
type errFile struct{ error }

// Run führt den Auftrag job aus. Die Daten gelten auch bei einem Fehler: Sie
// nennen, was bis dahin geschrieben ist.
func (r *Runner) Run(ctx context.Context, job string, p protocol.BackupRestoreParams) (protocol.RestoreData, error) {
	var data protocol.RestoreData
	snap, err := backup.ParseID(p.Snapshot)
	if err != nil {
		return data, fail(protocol.ErrCodeInvalidParams, "Stand: %w", err)
	}
	if err := r.ClaimRoot(r.Root); err != nil {
		return data, fail(protocol.ErrCodeIntegrity, "Zielordner %s nicht nutzbar: %w", r.Root, err)
	}
	data.Folder = filepath.Join(r.Root, snap.String())
	work := filepath.Join(r.Root, workName)
	if err := os.RemoveAll(work); err != nil { // Rest eines Abbruchs
		return data, fail("internal", "Arbeitsordner leeren: %w", err)
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return data, fail("internal", "Arbeitsordner anlegen: %w", err)
	}
	defer os.RemoveAll(work)

	x := &run{Runner: r, ctx: ctx, job: job, entry: p.Entry, snap: snap, data: &data, original: p.Mode == protocol.RestoreOriginal,
		list: filepath.Join(work, "liste"), part: filepath.Join(work, "datei"), seen: map[backup.Hash]place{}}
	defer x.closeDirs(nil)
	if x.original {
		data.Original = true
		if err := x.prepareHome(); err != nil {
			return data, err
		}
	}
	if err := x.fetchList(); err != nil {
		return data, err
	}
	if err := x.checkSpace(); err != nil {
		return data, err
	}
	if err := x.write(); err != nil {
		return data, err
	}
	if data.FailedCount > 0 {
		return data, fail(protocol.ErrCodeRestoreIncomplete, "%d Einträge nicht zurückgeschrieben, etwa %s", data.FailedCount, data.Failed[0])
	}
	return data, nil
}

type run struct {
	*Runner
	ctx        context.Context
	job        string
	entry      uint64
	snap       backup.ID
	data       *protocol.RestoreData
	list, part string

	need   map[string]space // Bytes, die noch zu schreiben sind, je Laufwerk
	linked map[uint64]bool  // Dateien, auf die Hardlinks zeigen

	// seen: wo ein schon geladener Chunk auf der Platte steht, damit er nur
	// einmal über das Netz kommt.
	seen  map[backup.Hash]place
	paths []string

	// Modus original.
	original bool
	users    map[string]string // alter Profilordner (klein) → neuer
	checked  time.Time         // letzte Prüfung des Vermerks
	open     []*spot           // offene Ordner, jeder im vorigen
}

// space ist der Bedarf auf einem Laufwerk; path liegt darauf.
type space struct {
	path  string
	bytes uint64
}

func (x *run) addNeed(path string, n int64) {
	vol := strings.ToLower(filepath.VolumeName(path))
	s := x.need[vol]
	if s.path == "" {
		s.path = path
	}
	s.bytes += uint64(n)
	x.need[vol] = s
}

type place struct {
	file int32 // Index in paths
	size int32
	off  int64
}

func note(list *[]string, count *int64, s string) {
	*count++
	if len(*list) < protocol.MaxRestoreNames {
		*list = append(*list, s)
	}
}

func (x *run) failed(path string, err error) {
	note(&x.data.Failed, &x.data.FailedCount, path+": "+err.Error())
	x.Log.Warn("Restore: Eintrag nicht zurückgeschrieben", "pfad", path, "err", err)
}

// retry wiederholt eine Anfrage, bis sie gelingt, endgültig scheitert oder
// GiveUp vorbei ist.
func (x *run) retry(f func() error) error {
	wait, waited := 2*time.Second, time.Duration(0)
	for {
		err := f()
		if err == nil {
			return nil
		}
		if x.ctx.Err() != nil {
			return x.ctx.Err()
		}
		var ae *client.APIError
		var local localError
		d := wait
		switch {
		case errors.As(err, &local):
			return fail("internal", "%w", local.error)
		case errors.Is(err, client.ErrRevoked):
			return fail(protocol.ErrCodeDownload, "%w", err)
		case errors.As(err, &ae):
			switch {
			case ae.Code == protocol.ErrCodeRestoreChunk:
				return errFile{errors.New("Inhalt im Repository nicht verfügbar")}
			case ae.Code == protocol.ErrCodeBackupBusy, ae.Status >= 500, ae.Status == http.StatusTooManyRequests:
				if ae.RetryAfter > 0 {
					d = time.Duration(ae.RetryAfter) * time.Second
				}
			default:
				code := protocol.ErrCodeDownload
				if ae.Code == protocol.ErrCodeRestoreGone || ae.Code == protocol.ErrCodeRestoreJob || ae.Code == protocol.ErrCodeRestoreNotAllowed || ae.Code == protocol.ErrCodeBackupOff {
					code = ae.Code
				}
				return fail(code, "%w", err)
			}
		}
		if waited >= x.GiveUp {
			return fail(protocol.ErrCodeDownload, "nach %s aufgegeben: %w", waited.Round(time.Minute), err)
		}
		d += time.Duration(rand.Int64N(int64(d)/4 + 1))
		x.Log.Info("Restore wartet auf den Server", "auftrag", x.job, "erneut_in", d.Round(time.Second), "err", err)
		if err := x.Wait(x.ctx, d); err != nil {
			return err
		}
		waited += d
		wait = min(wait*2, time.Minute)
	}
}

// localError ist ein Fehler auf diesem PC; erneut fragen hilft nicht.
type localError struct{ error }

type localWriter struct{ w io.Writer }

func (l localWriter) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if err != nil {
		err = localError{err}
	}
	return n, err
}

// fetchList holt die Liste und liest sie einmal ganz: Erst wenn sie bis zur
// Endzeile stimmt, schreibt der Agent etwas.
func (x *run) fetchList() error {
	bad := 0
	return x.retry(func() error {
		f, err := os.Create(x.list)
		if err != nil {
			return localError{err}
		}
		err = x.Source.RestoreList(x.ctx, x.job, localWriter{f})
		if cerr := f.Close(); err == nil && cerr != nil {
			err = localError{cerr}
		}
		if err != nil {
			return err
		}
		if err := x.scan(); err != nil {
			// Abgeschnitten kommt vor, etwa beim Neustart des Servers; eine
			// falsche Liste wird durch Wiederholen nicht richtig.
			if bad++; bad >= 3 {
				return localError{fmt.Errorf("Liste vom Server ungültig: %w", err)}
			}
			return err
		}
		return nil
	})
}

// node ist ein Ordner der Liste mit seinem Ziel, leer, wenn er sich nicht
// anlegen ließ.
type node struct {
	dst, src string
	spot     *spot
}

// item ist ein Eintrag der Liste: sein Ziel in WinFleet-Wiederherstellung,
// sein Pfad im Stand und im Modus original sein Platz am alten Ort. above
// meldet die Ordner über dem Eintrag des Auftrags. why nennt beim obersten
// Ordner eines Teils, warum er nicht an den alten Ort kommt.
type item struct {
	manifest.Entry
	dst, src string
	above    bool
	spot     *spot
	why      *reason
}

// each geht die Liste durch.
func (x *run) each(fn func(it item) (ok bool, err error)) error {
	f, err := os.Open(x.list)
	if err != nil {
		return err
	}
	defer f.Close()
	mr, err := manifest.NewReader(f)
	if err != nil {
		return err
	}
	if h := mr.Header(); h.Snapshot != x.snap {
		return fmt.Errorf("%w: Liste für Stand %s, erwartet %s", manifest.ErrFormat, h.Snapshot, x.snap)
	}
	dirs := map[uint64]node{0: {dst: x.data.Folder}}
	reached := false
	for {
		if err := x.ctx.Err(); err != nil {
			return err
		}
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		reached = reached || e.ID == x.entry
		name := e.Name
		if e.Kind == manifest.Volume && e.Label != "" {
			name = e.Label
		}
		parent := dirs[e.Parent]
		src := name
		if parent.src != "" {
			src = parent.src + `\` + name
		}
		dst := ""
		if parent.dst != "" {
			dst = filepath.Join(parent.dst, manifest.SafeName(folderName(e, name)))
		}
		it := item{Entry: e, dst: dst, src: src, above: !reached}
		if x.original {
			it.spot, it.why = x.place(parent.spot, e, name, e.ID == x.entry, it.above)
		}
		ok, err := fn(it)
		if err != nil {
			return err
		}
		if e.IsContainer() {
			if !ok {
				dst = ""
			}
			dirs[e.ID] = node{dst: dst, src: src, spot: it.spot}
		}
	}
	if !reached {
		return fmt.Errorf("%w: Eintrag %d fehlt in der Liste", manifest.ErrFormat, x.entry)
	}
	return nil
}

// folderName macht aus dem Volume C: den Ordner C.
func folderName(e manifest.Entry, name string) string {
	if e.Kind == manifest.Volume {
		return strings.TrimSuffix(name, ":")
	}
	return name
}

// scan prüft die Liste und zählt, was zu schreiben ist.
func (x *run) scan() error {
	x.need, x.linked = map[string]space{}, map[uint64]bool{}
	x.addNeed(x.Root, 0)
	return x.each(func(it item) (bool, error) {
		switch it.Kind {
		case manifest.Hardlink:
			x.linked[it.Link] = true
		case manifest.File:
			dst, target := it.dst, x.Root
			if it.spot != nil {
				if it.spot.class == omitted {
					return true, nil
				}
				if it.spot.class == atHome {
					fi, err := os.Lstat(it.spot.path)
					if err == nil && fi.Size() == it.Size {
						return true, nil
					}
					if err != nil {
						x.addNeed(it.spot.vol.path, it.Size)
						return true, nil
					}
				}
			}
			if fi, err := os.Lstat(dst); err != nil || fi.Size() != it.Size {
				x.addNeed(target, it.Size)
			}
		}
		return true, nil
	})
}

func (x *run) checkSpace() error {
	for _, s := range x.need {
		free, err := x.Free(s.path)
		if err != nil {
			return fail("internal", "freien Platz messen: %w", err)
		}
		if s.bytes+x.Reserve > free {
			return fail(protocol.ErrCodeBackupNoSpace, "zu wenig Platz auf %s: %s nötig und %s Reserve, frei sind %s",
				filepath.VolumeName(s.path), gb(s.bytes), gb(x.Reserve), gb(free))
		}
	}
	return nil
}

func gb(n uint64) string {
	return strings.Replace(fmt.Sprintf("%.1f GB", float64(n)/1e9), ".", ",", 1)
}

func (x *run) write() error {
	type stamp struct {
		path string
		t    time.Time
	}
	var times []stamp
	type origin struct {
		dst string // leer, wenn die Datei dort nicht mit ihrem Inhalt liegt
		e   manifest.Entry
	}
	origins := map[uint64]origin{} // Dateien, auf die Hardlinks zeigen
	if !x.original {               // sonst nur bei Bedarf
		if err := os.MkdirAll(x.data.Folder, 0o700); err != nil {
			return fail("internal", "Zielordner anlegen: %w", err)
		}
	}
	err := x.each(func(it item) (bool, error) {
		e, dst, src, above := it.Entry, it.dst, it.src, it.above
		if x.linked[e.ID] {
			// Auch wenn die Datei selbst nicht ans Ziel kommt: Ein Hardlink
			// auf sie braucht ihre Chunks.
			origins[e.ID] = origin{e: e}
		}
		if err := x.stillAllowed(); err != nil {
			return false, err
		}
		if s := it.spot; s != nil {
			if w := it.why; w != nil {
				switch {
				case w.failed:
					x.failed(src, errors.New(w.text))
				case s.class == omitted:
					note(&x.data.Omitted, &x.data.OmittedCount, src+": "+w.text)
				default:
					note(&x.data.Aside, &x.data.AsideCount, src+" → "+dst+": "+w.text)
				}
			}
			if s.class == omitted {
				return true, nil
			}
			if s.class == atHome && e.IsContainer() {
				x.homeDir(s, src, dst)
				return true, nil
			}
		}
		if dst == "" {
			x.failed(src, errors.New("übergeordneter Ordner fehlt"))
			return false, nil
		}
		if n := folderName(e, src[strings.LastIndexByte(src, '\\')+1:]); filepath.Base(dst) != n {
			note(&x.data.Renamed, &x.data.RenamedCount, src+" → "+filepath.Base(dst))
		}
		switch e.Kind {
		case manifest.Volume, manifest.Dir:
			if x.original {
				if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
					x.failed(src, err)
					return false, nil
				}
			}
			err := os.Mkdir(dst, 0o700)
			if err == nil {
				x.data.Dirs++
				if e.ModTime != 0 && !above {
					times = append(times, stamp{dst, time.Unix(0, e.ModTime)})
				}
				return true, nil
			}
			if fi, serr := os.Lstat(dst); serr == nil && fi.IsDir() {
				return true, nil // schon da
			}
			x.failed(src, err)
			return false, nil
		case manifest.Symlink, manifest.Junction:
			note(&x.data.Skipped, &x.data.SkippedCount, src+" → "+e.Target)
			return true, nil
		case manifest.Hardlink:
			o, ok := origins[e.Link]
			if !ok {
				x.failed(src, errors.New("Inhalt des Hardlinks fehlt in der Liste"))
				return true, nil
			}
			if _, err := os.Lstat(dst); !x.original && o.dst != "" && errors.Is(err, os.ErrNotExist) {
				if os.Link(o.dst, dst) == nil {
					x.data.Files++
					return true, nil
				}
			}
			e.Size, e.Chunks = o.e.Size, o.e.Chunks
			if e.ModTime == 0 {
				e.ModTime = o.e.ModTime
			}
		}
		var err error
		switch {
		case it.spot == nil:
			err = x.file(e, dst)
		case it.spot.class == atHome:
			err = x.homeFile(e, it.spot, src, dst)
		default:
			err = x.asideFile(e, dst)
		}
		if x.linked[e.ID] && err == nil {
			origins[e.ID] = origin{dst: dst, e: e}
		}
		var ef errFile
		if errors.As(err, &ef) {
			x.failed(src, ef.error)
			return true, nil
		}
		return true, err
	})
	// Ordnerzeiten zuletzt, weil jede Datei darin sie ändert; innen zuerst.
	for i := len(times) - 1; i >= 0; i-- {
		os.Chtimes(times[i].path, times[i].t, times[i].t)
	}
	var fe *Error
	if err != nil && !errors.As(err, &fe) && x.ctx.Err() == nil {
		err = fail("internal", "%w", err)
	}
	return err
}

// file schreibt eine Datei: erst in den Arbeitsordner, dann mit geprüftem
// Inhalt an ihren Platz. Eine halbe Datei gibt es im Ziel nie.
func (x *run) file(e manifest.Entry, dst string) error {
	if fi, err := os.Lstat(dst); err == nil {
		if same, err := sameContent(func() (*os.File, error) { return os.Open(dst) }, fi, e); err != nil {
			return errFile{err}
		} else if !same {
			return errFile{errors.New("dort liegt schon etwas anderes, nicht überschrieben")}
		}
		x.data.Existing++
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return errFile{err}
	}
	x.paths = append(x.paths, x.part)
	idx := int32(len(x.paths) - 1)
	f, err := os.OpenFile(x.part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	loaded, err := x.fill(f, e, idx)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		x.paths[idx] = ""
		return err
	}
	if e.ModTime != 0 {
		t := time.Unix(0, e.ModTime)
		os.Chtimes(x.part, t, t)
	}
	// Rename würde ersetzen; im geschützten Ordner schreibt sonst niemand,
	// die Prüfung oben gilt also noch.
	if err := os.Rename(x.part, dst); err != nil {
		x.paths[idx] = ""
		return errFile{err}
	}
	x.paths[idx] = dst
	x.data.Files++
	x.data.Bytes += e.Size
	x.data.Loaded += loaded
	return nil
}

// fill schreibt den Inhalt nach f. Fehler beim Schreiben brechen den Auftrag
// ab, denn sie träfen jede weitere Datei auch. idx ist der Platz in paths;
// bei -1 merkt es sich die Chunks nicht: Am alten Ort könnte ein Nutzer die
// Datei inzwischen durch einen Verweis ersetzt haben.
func (x *run) fill(f io.Writer, e manifest.Entry, idx int32) (loaded int64, err error) {
	var off int64
	for _, h := range e.Chunks {
		if err := x.ctx.Err(); err != nil {
			return loaded, err
		}
		if err := x.stillAllowed(); err != nil {
			return loaded, err
		}
		b := x.recall(h)
		if b == nil {
			if b, err = x.load(h); err != nil {
				return loaded, err
			}
			loaded += int64(len(b))
		}
		if off+int64(len(b)) > e.Size {
			return loaded, errFile{fmt.Errorf("Inhalt länger als %d Byte", e.Size)}
		}
		if _, err := f.Write(b); err != nil {
			return loaded, err
		}
		if idx >= 0 && len(x.seen) < maxSeen {
			x.seen[h] = place{file: idx, size: int32(len(b)), off: off}
		}
		off += int64(len(b))
	}
	if off != e.Size {
		return loaded, errFile{fmt.Errorf("%d statt %d Byte", off, e.Size)}
	}
	return loaded, nil
}

// recall liest einen schon geschriebenen Chunk von der Platte zurück; nil,
// wenn er dort nicht mehr mit diesem Inhalt steht.
func (x *run) recall(h backup.Hash) []byte {
	p, ok := x.seen[h]
	if !ok || x.paths[p.file] == "" {
		return nil
	}
	f, err := os.Open(x.paths[p.file])
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, p.size)
	if _, err := f.ReadAt(b, p.off); err != nil || backup.Sum(b) != h {
		return nil
	}
	return b
}

func (x *run) load(h backup.Hash) ([]byte, error) {
	for range 3 {
		var b []byte
		if err := x.retry(func() (err error) {
			b, err = x.Source.RestoreChunk(x.ctx, x.job, h.String())
			return err
		}); err != nil {
			return nil, err
		}
		if backup.Sum(b) == h {
			return b, nil
		}
		x.Log.Warn("Restore: Chunk mit falschem Inhalt, erneut", "chunk", h.String())
	}
	return nil, errFile{errors.New("Inhalt vom Server passt nicht zur Prüfsumme")}
}

// sameContent vergleicht eine vorhandene Datei mit dem Eintrag, zerlegt mit
// demselben Chunker wie bei der Sicherung.
func sameContent(open func() (*os.File, error), fi os.FileInfo, e manifest.Entry) (bool, error) {
	if !fi.Mode().IsRegular() || fi.Size() != e.Size {
		return false, nil
	}
	f, err := open()
	if err != nil {
		return false, err
	}
	defer f.Close()
	c := chunker.New(f)
	for i := 0; ; i++ {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return i == len(e.Chunks), nil
		}
		if err != nil {
			return false, err
		}
		if i >= len(e.Chunks) || backup.Sum(b) != e.Chunks[i] {
			return false, nil
		}
	}
}

// Sleep wartet d oder bis ctx endet; der Standard für Wait.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
