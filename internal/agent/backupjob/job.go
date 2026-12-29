package backupjob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/chunker"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Volume ist ein Volume im Snapshot.
type Volume struct {
	GUID  string // Kleinbuchstaben ohne Klammern
	Label string // etwa "C:", leer ohne Laufwerksbuchstaben
	Drive byte   // Laufwerksbuchstabe in Großbuchstaben, 0 ohne
	Root  string // Pfad zum Lesen, etwa \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3
	// Files machen es zu einem Volume aus dem Speicher ohne Ordner, etwa mit
	// den Beschreibungen der VMs. Ausschlüsse gelten dort nicht.
	Files []MemFile
}

// MemFile ist eine Datei, die der Agent selbst in den Stand legt.
type MemFile struct {
	Name string
	Data []byte
}

// Watch ist eine Datei, deren Verbleib der Aufrufer wissen will.
type Watch struct {
	Volume string // GUID
	Path   string // auf dem Volume, ohne führenden Backslash
}

func (w Watch) key() string { return w.Volume + `\` + strings.ToLower(w.Path) }

// alwaysRead sind Dateien, die ein Programm dauerhaft offen hält. Windows
// trägt ihre Änderungszeit oft erst beim Schließen ein; eine laufende VM sähe
// sonst unverändert aus, und der Stand behielte ihren alten Inhalt.
var alwaysRead = map[string]bool{".vhdx": true, ".avhdx": true, ".vhd": true, ".avhd": true, ".vhds": true,
	".vmrs": true, ".vmgs": true, ".vmcx": true, ".vmdk": true, ".vdi": true,
	".mdf": true, ".ndf": true, ".ldf": true, ".edb": true}

func isAlwaysRead(name string) bool { return alwaysRead[strings.ToLower(filepath.Ext(name))] }

func (v Volume) display(comps []string) string {
	base := v.Label
	if base == "" {
		base = "{" + v.GUID + "}"
	}
	return base + `\` + strings.Join(comps, `\`)
}

// Job ist ein Sicherungslauf über schon erstellte Snapshots. Beginn und Ende
// beim Server, Snapshot und Zeitplan liegen beim Aufrufer.
type Job struct {
	Server  Server
	Run     protocol.BackupBeginResponse
	PC      backup.ID
	Policy  protocol.BackupPolicy
	Volumes []Volume
	FS      FS
	// Match ohne Rules: Die Regeln kommen aus der Sicherungs-Policy.
	Match MatchConfig
	// MSItems sind die Listen von Microsoft, wie sie in der Registry stehen.
	MSItems []MSItem
	Getenv  func(string) string
	State   string    // Ordner der lokalen Kopie, nur für SYSTEM
	Created time.Time // Zeitpunkt des Snapshots
	Now     func() time.Time
	Log     *slog.Logger
	// Base ist der Anfang des Berichts: Art des Laufs, Writer, nicht
	// gesicherte Volumes.
	Base Report
	// Stop meldet einen Grund zum Anhalten, etwa battery oder window_end;
	// leer heißt weiter. Der Lauf lädt dann den gesammelten Pack noch hoch
	// und endet mit *StopError.
	Stop func() string
	// Watch und Finish: Vor dem Abschluss bekommt Finish den Bericht und zu
	// jeder beobachteten Datei ihre Größe im Stand; fehlt sie dort, ist ok
	// falsch.
	Watch  []Watch
	Finish func(rep *Report, saved func(Watch) (size int64, ok bool))
	// Progress nimmt den Stand für die Anzeige auf, nil ohne.
	Progress *Progress
	// Background führt die Leser und den Upload mit niedriger Priorität aus
	// (I14), nil ohne. Den Aufruf von Execute selbst hüllt der Aufrufer ein.
	Background func(func())

	readers int // Tests; 0 heißt DefaultReaders
}

// StopError: Der Lauf hat auf Stop hin angehalten.
type StopError struct{ Reason string }

func (e *StopError) Error() string { return "Sicherung angehalten: " + e.Reason }

// Result ist ein abgeschlossener Stand.
type Result struct {
	Snapshot       string
	ManifestSHA256 string
	Report         Report
}

// ErrManifestTooLarge: Das Manifest hat mehr Chunks, als ein Abschluss
// nennen darf.
var ErrManifestTooLarge = errors.New("Manifest zu groß")

// Execute führt den Lauf aus. Bei einem Fehler bleibt die lokale Kopie
// unverändert; was hochgeladen ist, bleibt beim Server (I23).
func (j *Job) Execute(ctx context.Context) (Result, error) {
	if j.Now == nil {
		j.Now = time.Now
	}
	if j.Log == nil {
		j.Log = slog.New(slog.DiscardHandler)
	}
	if j.Getenv == nil {
		j.Getenv = os.Getenv
	}
	if err := os.MkdirAll(j.State, 0o700); err != nil {
		return Result{}, err
	}
	ms, bad := ParseMS(j.MSItems, j.Getenv)
	cfg := j.Match
	cfg.Microsoft, cfg.Rules = ms, j.Policy.Rules
	m, err := NewMatcher(cfg)
	if err != nil {
		return Result{}, err
	}
	w := &walker{j: j, m: m, hits: make([]Count, m.Len()), uncounted: map[int]bool{}, links: map[uint64]uint64{}, dropped: map[uint64]bool{},
		confirmed: map[markerKey]bool{}, found: map[markerKey]bool{}, rep: j.Base}
	start := j.Now()
	if w.rep.Kind == "" {
		w.rep.Kind = protocol.BackupKindNow
	}
	// fail liefert den Bericht bis hierher mit dem Fehler. Beim Anhalten
	// geht der gesammelte Pack noch hoch.
	fail := func(err error) (Result, error) {
		var se *StopError
		if errors.As(err, &se) && w.p != nil {
			if ferr := w.p.flush(); ferr != nil {
				err = ferr
			}
		}
		w.rep.Seconds = int64(j.Now().Sub(start) / time.Second)
		w.rep.DefenderExclusion = j.Progress.wasExcluded()
		return Result{Report: w.rep}, err
	}
	for _, it := range bad {
		w.rep.MicrosoftBad = addList(w.rep.MicrosoftBad, MSEntry{MSItem: it}.Label(), protocol.MaxReportList*4)
	}
	w.watch = map[string]int64{}
	for _, x := range j.Watch {
		w.watch[x.key()] = -1
	}
	for _, mk := range j.Policy.Markers {
		w.confirmed[markerKey{mk.Volume, strings.ToLower(mk.Path), mk.SHA256}] = true
	}

	meta, _ := loadMeta(j.State)
	now := j.Now()
	full := meta.FullRead.IsZero() || now.Sub(meta.FullRead) >= time.Duration(j.Policy.FullReadDays)*24*time.Hour
	pf, pr, err := openPrev(j.State, j.Run.LastManifest, j.PC)
	if err != nil {
		j.Log.Info("Sicherung: ohne lokale Kopie des letzten Manifests", "grund", err)
		full = true
	} else {
		defer pf.Close()
		w.prev = newPrevCursor(pr)
	}
	// Ein Lauf ohne Stand hat vielleicht schon einen Teil erledigt. Was sich
	// seitdem nicht geändert hat, liest dieser nicht noch einmal.
	if err := keepInterrupted(j.State); err != nil {
		j.Log.Warn("Sicherung: abgebrochener Lauf lässt sich nicht fortsetzen", "err", err)
	}
	info := RunInfo{Base: j.Run.LastManifest, Full: full, Since: now.UTC()}
	rf, rr, old, err := openResume(j.State, j.Run.LastManifest, j.PC, full, now)
	switch {
	case err == nil:
		defer rf.Close()
		w.resume = newPrevCursor(rr)
		info.Since = old.Since
		j.Log.Info("Sicherung: setzt einen Lauf ohne Stand fort", "seit", old.Since)
	case !errors.Is(err, os.ErrNotExist):
		j.Log.Info("Sicherung: ohne Reste des letzten Laufs", "grund", err)
	}
	w.oldMS = meta.Microsoft
	w.full = full
	w.rep.FullRead = full

	vols := slices.Clone(j.Volumes)
	slices.SortFunc(vols, func(a, b Volume) int { return strings.Compare(a.GUID, b.GUID) })
	// Ohne Stand beim Server kennt niemand die Gesamtmenge: vorher zählen.
	// Danach dient die Größe des letzten Stands als Schätzung.
	if j.Progress != nil && j.Run.LastManifest == "" {
		if err := w.countAll(vols, ctx.Err); err != nil {
			return fail(err)
		}
		n := j.Progress.Get().Total
		j.Log.Info("Sicherung: vor dem ersten Stand gezählt", "dateien", n.Files, "bytes", n.Bytes, "sekunden", int64(j.Now().Sub(start)/time.Second))
	}

	snap, err := backup.NewID()
	if err != nil {
		return fail(err)
	}
	ib, err := json.Marshal(info)
	if err != nil {
		return fail(err)
	}
	tmpPath := filepath.Join(j.State, tmpManifest)
	// Erst das alte Manifest weg, dann die Beschreibung des neuen: Sie darf
	// nie neben einem fremden stehen.
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	if err := writeSync(filepath.Join(j.State, runMeta), ib); err != nil {
		return fail(err)
	}
	tf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return fail(err)
	}
	defer tf.Close()
	sum := sha256.New()
	mw, err := manifest.NewWriter(io.MultiWriter(tf, sum), manifest.Header{Format: manifest.Format, Snapshot: snap, PC: j.PC, Created: j.Created.UTC()})
	if err != nil {
		return fail(err)
	}
	w.mw = mw
	defer mw.Flush() // für den nächsten Lauf, falls dieser abbricht
	background := j.Background
	if background == nil {
		background = func(f func()) { f() }
	}
	readers := j.readers
	if readers == 0 {
		readers = DefaultReaders
	}
	// Upload und Leser enden vor der Rückgabe, auch bei einem Fehler: Danach
	// verschwindet der Snapshot, und der Server erfährt das Ende des Laufs.
	w.p = newPipeline(ctx, j.Server, j.Run.RunID, int64(j.Policy.BandwidthKBps)*1024, j.Now, background)
	w.p.emit, w.p.rep = w.emit, &w.rep
	defer w.p.close()
	w.rd = newReaders(ctx, j.FS, readers, background)
	defer w.rd.close()

	for _, v := range vols {
		j.Progress.phase(protocol.BackupPhaseFiles, v.progressName())
		if err := w.volume(v); err != nil {
			return fail(err)
		}
		if err := w.finishReads(); err != nil {
			return fail(err)
		}
	}
	if err := w.drain(); err != nil {
		return fail(err)
	}
	if w.prev != nil && w.prev.err != nil {
		j.Log.Warn("Sicherung: lokale Kopie des letzten Manifests nicht ganz lesbar", "err", w.prev.err)
	}
	if err := mw.Close(); err != nil {
		return fail(err)
	}
	if err := tf.Sync(); err != nil {
		return fail(err)
	}
	w.finishReport(ms)
	if j.Finish != nil {
		j.Finish(&w.rep, func(x Watch) (int64, bool) {
			n, ok := w.watch[x.key()]
			return max(n, 0), ok && n >= 0
		})
	}

	// Manifest wie eine Datei zerlegt hochladen.
	j.Progress.phase(protocol.BackupPhaseCommit, "")
	hashes, size, err := w.uploadManifest(tf)
	if err != nil {
		return fail(err)
	}
	w.rep.ManifestBytes, w.rep.ManifestChunks = size, len(hashes)
	w.rep.Seconds = int64(j.Now().Sub(start) / time.Second)
	w.rep.DefenderExclusion = j.Progress.wasExcluded()
	rep := w.rep
	resp, err := j.Server.BackupCommit(ctx, j.Run.RunID, protocol.BackupCommitRequest{Manifest: hashes, Report: &rep})
	if err != nil {
		return fail(fmt.Errorf("Abschluss: %w", err))
	}
	local := hex.EncodeToString(sum.Sum(nil))
	if resp.ManifestSHA256 != local || resp.Snapshot != snap.String() {
		return fail(fmt.Errorf("Abschluss: Server nennt Stand %s mit SHA-256 %s, erwartet %s mit %s",
			resp.Snapshot, resp.ManifestSHA256, snap, local))
	}
	if err := tf.Close(); err != nil {
		return fail(err)
	}
	// Windows benennt und löscht keine offene Datei.
	if pf != nil {
		pf.Close()
	}
	if rf != nil {
		rf.Close()
	}
	nm := Meta{Snapshot: snap.String(), SHA256: local, Created: j.Created.UTC(), FullRead: meta.FullRead}
	if full {
		nm.FullRead = info.Since
	}
	for _, e := range ms {
		nm.Microsoft = append(nm.Microsoft, e.Label())
	}
	if err := commitState(j.State, nm); err != nil {
		// Der Stand gilt beim Server. Ohne lokale Kopie liest der nächste
		// Lauf alles neu.
		j.Log.Warn("Sicherung: lokale Kopie des Manifests", "err", err)
	}
	dropResume(j.State)
	return Result{Snapshot: snap.String(), ManifestSHA256: local, Report: w.rep}, nil
}

type markerKey struct{ vol, path, sha string }

type walker struct {
	j    *Job
	m    *Matcher
	mw   *manifest.Writer
	p    *pipeline
	rd   *readers
	prev *prevCursor
	// resume ist das Manifest eines Laufs ohne Stand, nil ohne.
	resume *prevCursor
	full   bool
	rep    Report
	hits   []Count // je Regel
	// uncounted sind Regeln mit Treffer, deren Ordner nicht gezählt wurde.
	uncounted map[int]bool
	id        uint64
	// links ordnet Dateinummern dem ersten Eintrag zu (Hardlinks), je
	// Volume.
	links     map[uint64]uint64
	dropped   map[uint64]bool
	confirmed map[markerKey]bool
	found     map[markerKey]bool
	oldMS     []string // Einträge von Microsoft beim letzten Lauf
	// watch hält zu Job.Watch die Größe im Stand, -1 solange sie fehlt.
	watch map[string]int64
}

// saw merkt sich eine geschriebene Datei, wenn sie beobachtet wird.
func (w *walker) saw(key string, size int64) {
	if _, ok := w.watch[key]; ok && key != "" {
		w.watch[key] = size
	}
}

func (w *walker) next() uint64 { w.id++; return w.id }

// emit schreibt einen fertigen Eintrag ins Manifest.
func (w *walker) emit(it *item) error {
	if it.drop {
		w.dropped[it.e.ID] = true
		return nil
	}
	if it.e.Kind == manifest.Hardlink && w.dropped[it.e.Link] {
		addSkip(&w.rep, Skipped{Path: it.path, Reason: SkipHardlink})
		return nil
	}
	if err := w.mw.Add(it.e); err != nil {
		return fmt.Errorf("Manifest: %w", err)
	}
	switch it.e.Kind {
	case manifest.File:
		w.rep.Saved.Add(cnt(1, it.e.Size))
		if it.reused && !it.reread {
			w.rep.Reused.Add(cnt(1, it.e.Size))
		} else {
			w.rep.Read.Add(cnt(1, it.e.Size))
		}
		if it.reread {
			w.rep.Reread++
		}
		addGrowth(&w.rep, Growth{Path: it.path, Size: it.e.Size, Uploaded: it.uploaded})
		w.saw(it.watch, it.e.Size)
	case manifest.Dir:
		w.rep.Dirs++
	case manifest.Symlink, manifest.Junction:
		w.rep.Links++
	case manifest.Hardlink:
		w.rep.Hardlinks++
		w.saw(it.watch, 0)
	}
	return nil
}

// drain leert alle Puffer und liest Dateien mit fehlenden Chunks neu.
func (w *walker) drain() error {
	for {
		if err := w.settle(); err != nil {
			return err
		}
		if err := w.p.flush(); err != nil {
			return err
		}
		if len(w.p.reread) == 0 {
			return w.p.pop()
		}
	}
}

// settle liest Dateien neu, deren übernommene Chunks dem Server fehlten.
func (w *walker) settle() error {
	for len(w.p.reread) > 0 {
		it := w.p.reread[0]
		w.p.reread = w.p.reread[1:]
		if err := w.readFile(it); err != nil {
			return err
		}
	}
	return nil
}

func (w *walker) volume(v Volume) error {
	clear(w.links)
	if v.Files != nil {
		return w.memory(v)
	}
	root := Join(v.Root)
	ents, err := w.j.FS.ReadDir(root)
	if err != nil {
		addSkip(&w.rep, Skipped{Path: v.display(nil), Reason: SkipUnreadable, Detail: err.Error()})
		return nil
	}
	if w.repoVolume(v, ents) {
		w.rep.RepoVolumes = addList(w.rep.RepoVolumes, v.display(nil), protocol.MaxReportList)
		return nil
	}
	for _, e := range ents {
		if isRepoConfig(e) {
			w.rep.RepoFiles = addList(w.rep.RepoFiles, v.display([]string{e.Name}), protocol.MaxReportList)
		}
	}
	if excl, err := w.marker(v, nil, ents); err != nil || excl {
		return err
	}
	if id, ok := w.m.Volume(v.Drive); ok {
		w.hits[id].Add(w.size(root))
		return nil
	}
	w.rep.Volumes++
	id := w.next()
	vol := &item{e: manifest.Entry{ID: id, Kind: manifest.Volume, Name: v.GUID, Label: v.Label}}
	if err := w.p.enqueue(vol); err != nil {
		return err
	}
	return w.dir(v, nil, nil, id, ents)
}

// memory schreibt ein Volume aus dem Speicher.
func (w *walker) memory(v Volume) error {
	id := w.next()
	if err := w.p.enqueue(&item{e: manifest.Entry{ID: id, Kind: manifest.Volume, Name: v.GUID, Label: v.Label}}); err != nil {
		return err
	}
	files := slices.Clone(v.Files)
	slices.SortFunc(files, func(a, b MemFile) int { return strings.Compare(a.Name, b.Name) })
	for _, f := range files {
		it := &item{path: v.display([]string{f.Name}), mem: f.Data, e: manifest.Entry{ID: w.next(), Parent: id, Kind: manifest.File, Name: f.Name,
			ModTime: w.j.Created.UnixNano()}, open: true}
		if err := w.p.enqueue(it); err != nil {
			return err
		}
		if err := w.readFile(it); err != nil {
			return err
		}
	}
	return nil
}

// dir geht einen Ordner durch, dessen Eintrag schon geschrieben ist.
func (w *walker) dir(v Volume, comps, lc []string, parent uint64, ents []Entry) error {
	slices.SortFunc(ents, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	fileRules := w.m.FileRules(v.Drive, lc)
	for _, e := range ents {
		if err := w.p.ctx.Err(); err != nil {
			return err
		}
		if err := w.stopped(); err != nil {
			return err
		}
		cc := append(slices.Clip(comps), e.Name)
		lcc := append(slices.Clip(lc), strings.ToLower(e.Name))
		path := Join(v.Root, cc...)
		if e.BadName || !validName(e.Name) {
			addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipBadName, Size: e.Size})
			continue
		}
		if e.IsDir() {
			if err := w.subdir(v, cc, lcc, parent, e, path); err != nil {
				return err
			}
			continue
		}
		if id, ok := File(fileRules, lcc[len(lcc)-1]); ok {
			w.hits[id].Add(cnt(1, e.Size))
			continue
		}
		if err := w.file(v, cc, parent, e, path); err != nil {
			return err
		}
		if err := w.settle(); err != nil {
			return err
		}
		if err := w.limitQueue(); err != nil {
			return err
		}
	}
	return nil
}

func (w *walker) subdir(v Volume, cc, lcc []string, parent uint64, e Entry, path string) error {
	if e.Attr&AttrReparsePoint != 0 && !IsCloudTag(e.Tag) {
		if isLinkTag(e.Tag) {
			return w.link(v, cc, parent, e, path)
		}
		addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipReparse, Detail: fmt.Sprintf("0x%08X", e.Tag)})
		return nil
	}
	if id, ok := w.m.Dir(v.Drive, lcc, SrcFixed, SrcMicrosoft); ok {
		if w.m.Uncounted(id) {
			w.uncounted[id] = true
		} else {
			w.hits[id].Add(w.size(path))
		}
		return nil
	}
	ents, err := w.j.FS.ReadDir(path)
	if err != nil {
		addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipUnreadable, Detail: err.Error()})
		ents = nil
	}
	if excl, err := w.marker(v, cc, ents); err != nil || excl {
		return err
	}
	if id, ok := w.m.Dir(v.Drive, lcc, SrcRule, SrcRule); ok {
		w.hits[id].Add(w.size(path))
		return nil
	}
	id := w.next()
	it := &item{e: manifest.Entry{ID: id, Parent: parent, Kind: manifest.Dir, Name: e.Name, ModTime: e.ModTime, Attr: e.Attr}}
	if err := w.p.enqueue(it); err != nil {
		return err
	}
	return w.dir(v, cc, lcc, id, ents)
}

func isLinkTag(tag uint32) bool {
	return tag == TagSymlink || tag == TagMountPoint || tag&tagSurrogate != 0
}

func (w *walker) link(v Volume, cc []string, parent uint64, e Entry, path string) error {
	target, err := w.j.FS.Readlink(path)
	if err != nil || target == "" || len(target) > 8192 || !utf8.ValidString(target) || strings.ContainsRune(target, 0) {
		d := "Ziel leer oder unzulässig"
		if err != nil {
			d = err.Error()
		}
		addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipLink, Detail: d})
		return nil
	}
	kind := manifest.Symlink
	if e.Tag == TagMountPoint {
		kind = manifest.Junction
	}
	it := &item{e: manifest.Entry{ID: w.next(), Parent: parent, Kind: kind, Name: e.Name, ModTime: e.ModTime, Attr: e.Attr, Target: target}}
	return w.p.enqueue(it)
}

func (w *walker) file(v Volume, cc []string, parent uint64, e Entry, path string) error {
	switch classify(e) {
	case fileCloud:
		w.rep.Cloud.Add(cnt(1, e.Size))
		return nil
	case fileLink:
		return w.link(v, cc, parent, e, path)
	case fileReparse:
		addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipReparse, Size: e.Size, Detail: fmt.Sprintf("0x%08X", e.Tag)})
		return nil
	case fileEFS:
		addSkip(&w.rep, Skipped{Path: v.display(cc), Reason: SkipEFS, Size: e.Size})
		return nil
	}
	id := w.next()
	watch := ""
	if len(w.watch) > 0 {
		watch = Watch{Volume: v.GUID, Path: strings.Join(cc, `\`)}.key()
	}
	fileID := ""
	if e.FileID != 0 {
		fileID = strconv.FormatUint(e.FileID, 16)
		if first, ok := w.links[e.FileID]; ok {
			return w.p.enqueue(&item{path: v.display(cc), watch: watch, e: manifest.Entry{ID: id, Parent: parent, Kind: manifest.Hardlink, Name: e.Name, Link: first}})
		}
		w.links[e.FileID] = id
	}
	it := &item{path: v.display(cc), src: path, watch: watch, size: e.Size, e: manifest.Entry{ID: id, Parent: parent, Kind: manifest.File, Name: e.Name,
		Size: e.Size, ModTime: e.ModTime, Attr: e.Attr, FileID: fileID}}
	where := append([]string{v.GUID}, cc...)
	unchanged := func(p manifest.Entry, ok bool) bool {
		return ok && p.Kind == manifest.File && p.Size == e.Size && p.ModTime == e.ModTime && p.FileID == fileID
	}
	pe, had := w.prev.Seek(where)
	same := unchanged(pe, had)
	re, had := w.resume.Seek(where)
	resumed := unchanged(re, had)
	always := isAlwaysRead(e.Name)
	if !always && (resumed || same && !w.full) {
		from := pe.Chunks
		if resumed {
			from = re.Chunks
			if same && !slices.Equal(pe.Chunks, re.Chunks) {
				w.rep.ChangedSameTime++
			}
		}
		it.reused, it.open = true, true
		it.e.Chunks = slices.Clone(from)
		if err := w.p.enqueue(it); err != nil {
			return err
		}
		for _, h := range it.e.Chunks {
			if err := w.p.push(ref{h: h, kind: protocol.BackupChunkData, it: it}); err != nil {
				return err
			}
		}
		w.doneFile(it)
		it.open = it.reread // bleibt offen, wenn schon zum Neulesen vorgemerkt
		return w.p.pop()
	}
	it.open = true
	if err := w.p.enqueue(it); err != nil {
		return err
	}
	f := &readJob{it: it, src: path}
	if same && !always {
		f.check, f.prev = true, slices.Clone(pe.Chunks)
	}
	return w.startRead(f)
}

// stopped prüft Stop.
func (w *walker) stopped() error {
	if w.j.Stop == nil {
		return nil
	}
	if r := w.j.Stop(); r != "" {
		return &StopError{Reason: r}
	}
	return nil
}

func (w *walker) open(it *item) (io.ReadCloser, error) {
	if it.mem != nil {
		return io.NopCloser(bytes.NewReader(it.mem)), nil
	}
	return w.j.FS.Open(it.src)
}

// marker prüft die Markierungsdatei eines Ordners (I13). Bestätigt nimmt
// sie den Ordner aus; sonst steht sie im Bericht, und der Ordner wird
// gesichert.
func (w *walker) marker(v Volume, cc []string, ents []Entry) (bool, error) {
	me := markerEntry(ents)
	if me == nil {
		return false, nil
	}
	mpath := `\` + strings.Join(cc, `\`)
	dirPath := Join(v.Root, cc...)
	rep := MarkerReport{Volume: v.GUID, Label: v.Label, Path: mpath, State: MarkerInvalid}
	content, sha, err := readMarker(w.j.FS, Join(v.Root, append(slices.Clip(cc), me.Name)...), me.Size)
	if err == nil {
		rep.SHA256, rep.Content, rep.State = sha, content, MarkerPending
		k := markerKey{v.GUID, strings.ToLower(mpath), sha}
		if w.confirmed[k] {
			w.found[k] = true
			rep.State = MarkerConfirmed
		}
	}
	rep.BackupCount = w.size(dirPath)
	if len(w.rep.Markers) < protocol.MaxReportMarkers {
		w.rep.Markers = append(w.rep.Markers, rep)
	}
	return rep.State == MarkerConfirmed, nil
}

func readMarker(fsys FS, path string, size int64) (string, string, error) {
	if size > MaxMarkerSize {
		return "", "", errors.New("größer als 4 KB")
	}
	f, err := fsys.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxMarkerSize+1))
	if err != nil {
		return "", "", err
	}
	if len(b) > MaxMarkerSize || !utf8.Valid(b) {
		return "", "", errors.New("größer als 4 KB oder kein UTF-8")
	}
	s := sha256.Sum256(b)
	return string(b), hex.EncodeToString(s[:]), nil
}

// size zählt Dateien und Bytes eines ausgenommenen Ordners, ohne zu lesen
// und ohne Verweisen zu folgen.
func (w *walker) size(path string) Count {
	var c Count
	ents, err := w.j.FS.ReadDir(path)
	if err != nil {
		return c
	}
	for _, e := range ents {
		switch {
		case e.IsDir() && e.Attr&AttrReparsePoint != 0 && !IsCloudTag(e.Tag):
		case e.IsDir():
			c.Add(w.size(Join(path, e.Name)))
		default:
			c.Add(cnt(1, e.Size))
		}
	}
	return c
}

func (w *walker) uploadManifest(f *os.File) ([]string, int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	c := chunker.New(f)
	var hashes []string
	var size int64
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		h := backup.Sum(b)
		hashes = append(hashes, h.String())
		size += int64(len(b))
		if len(hashes) > protocol.MaxBackupManifest {
			return nil, 0, ErrManifestTooLarge
		}
		if err := w.p.push(ref{h: h, kind: protocol.BackupChunkManifest, data: slices.Clone(b)}); err != nil {
			return nil, 0, err
		}
	}
	if err := w.p.flush(); err != nil {
		return nil, 0, err
	}
	return hashes, size, nil
}

// finishReport fasst die Treffer je Regel zusammen. Regeln aus dem
// Webinterface und Einträge von Microsoft stehen immer im Bericht, auch
// ohne Treffer; feste Ausschlüsse nur mit Treffern. Ein fester Ausschluss mit
// 0 Dateien heißt deshalb: getroffen, aber nicht gezählt.
func (w *walker) finishReport(ms []MSEntry) {
	type key struct {
		src   Source
		label string
	}
	idx := map[key]int{}
	known := map[string]bool{}
	for _, l := range w.oldMS {
		known[l] = true
	}
	for id := 0; id < w.m.Len(); id++ {
		src, label := w.m.Rule(id)
		c := w.hits[id]
		k := key{src, label}
		i, ok := idx[k]
		if !ok {
			if (src == SrcFixed && c.Files == 0 && !w.uncounted[id]) || len(w.rep.Excluded) >= protocol.MaxReportExcluded {
				continue
			}
			idx[k] = len(w.rep.Excluded)
			w.rep.Excluded = append(w.rep.Excluded, Excluded{Source: src.String(), Label: label,
				New: src == SrcMicrosoft && len(w.oldMS) > 0 && !known[label]})
			i = idx[k]
		}
		w.rep.Excluded[i].Add(c)
	}
	// Ein Profil-Eintrag von Microsoft ohne Profile hat keine Regel.
	for _, e := range ms {
		if _, ok := idx[key{SrcMicrosoft, e.Label()}]; !ok && len(w.rep.Excluded) < protocol.MaxReportExcluded {
			idx[key{SrcMicrosoft, e.Label()}] = len(w.rep.Excluded)
			w.rep.Excluded = append(w.rep.Excluded, Excluded{Source: SrcMicrosoft.String(), Label: e.Label()})
		}
	}
	for _, mk := range w.j.Policy.Markers {
		k := markerKey{mk.Volume, strings.ToLower(mk.Path), mk.SHA256}
		if !w.found[k] && w.walked(mk.Volume) && len(w.rep.Markers) < protocol.MaxReportMarkers {
			w.rep.Markers = append(w.rep.Markers, MarkerReport{Volume: mk.Volume, Path: mk.Path, SHA256: mk.SHA256, State: MarkerMissing})
		}
	}
}

func (w *walker) walked(guid string) bool {
	for _, v := range w.j.Volumes {
		if v.GUID == guid {
			return true
		}
	}
	return false
}

// validName prüft wie das Manifest: kein Steuerzeichen, höchstens 1024 Byte.
func validName(s string) bool {
	if s == "" || len(s) > 1024 || s == "." || s == ".." || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' || r == '/' {
			return false
		}
	}
	return true
}
