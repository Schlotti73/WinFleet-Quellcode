package backuprepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// Umzug und zweite Kopie (I6, I9, I21) arbeiten auf Dateien: Packs werden
// nie geändert, also genügen Name und Größe für „schon da“; Stände,
// Schlüsseldatei und Kennungsdatei werden Byte für Byte verglichen. Jede
// übertragene Datei wird nach dem Schreiben erneut gelesen und gegen den
// SHA-256 der Quelle geprüft.

// MarkerCopy kennzeichnet die zweite Kopie (I13).
const MarkerCopy = "angelegt vom WinFleet-Server: zweite Kopie der Datensicherung\n"

// copyStateFile liegt in der Wurzel der Kopie: seit wann dort Dateien liegen,
// die auf F: fehlen.
const copyStateFile = "winfleet-copy.json"

// Vorgaben aus I21.
const (
	DefaultCopyDelay = 30 * 24 * time.Hour
	massDeleteShare  = 0.20
)

// ErrMassDelete: Der Lauf würde mehr als 20 % der Packs auf der Kopie
// löschen (I21).
var ErrMassDelete = errors.New("zu viele Packs zu löschen")

// CopyInfo merkt sich eine eingerichtete Kopie in backup/repo.json.
type CopyInfo struct {
	Path   string    `json:"path"`
	Volume string    `json:"volume"`
	Last   time.Time `json:"last"`
	Packs  int       `json:"packs"`
	Bytes  int64     `json:"bytes"`
}

// repoFiles listet die Dateien eines Repositorys mit ihrer Größe, Pfade mit
// "/". Was nicht zum Format gehört (tmp/, Markierung, Zustand der Kopie),
// fehlt.
func repoFiles(root string, withDeleted bool) (map[string]int64, error) {
	out := map[string]int64{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // vom Aufräumen gelöscht
			}
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "tmp" || (rel == "deleted" && !withDeleted) {
				return fs.SkipDir
			}
			return nil
		}
		if !repoFile(rel, withDeleted) {
			return nil
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		out[rel] = info.Size()
		return nil
	})
	return out, err
}

func repoFile(rel string, withDeleted bool) bool {
	dir, name := filepath.ToSlash(filepath.Dir(rel)), filepath.Base(rel)
	switch {
	case rel == "winfleet-repo.json", rel == "keys/recovery.json", rel == "keys/guardian.json":
		return true
	case strings.HasPrefix(dir, "packs/") && strings.Count(dir, "/") == 1:
		return strings.HasSuffix(name, ".pack")
	case dir == "snapshots":
		return strings.HasSuffix(name, ".snap")
	case dir == "deleted":
		return withDeleted && strings.HasSuffix(name, ".snap")
	}
	return false
}

func isPack(rel string) bool { return strings.HasPrefix(rel, "packs/") }

// copyOrder: Packs zuerst, dann Stände, Schlüssel und zuletzt die
// Kennungsdatei. Eine abgebrochene erste Kopie ist so noch kein Repository.
func copyOrder(files map[string]int64) []string {
	rank := func(rel string) int {
		switch {
		case isPack(rel):
			return 0
		case rel == "keys/recovery.json", rel == "keys/guardian.json":
			return 2
		case rel == "winfleet-repo.json":
			return 3
		}
		return 1
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return keys
}

// copyFile kopiert über eine temporäre Datei mit fsync und prüft das
// Ergebnis gegen den SHA-256 der gelesenen Bytes.
func copyFile(src, dst, tmpDir string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	out, err := os.CreateTemp(tmpDir, "copy-*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := out.Name()
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(out, h), in, make([]byte, 1<<20))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = verifyFile(tmp, h.Sum(nil))
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

func verifyFile(path string, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return fmt.Errorf("%s nach dem Kopieren anders als die Quelle", path)
	}
	return nil
}

func sameContent(a, b string) (bool, error) {
	x, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	y, err := os.ReadFile(b)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(x, y), nil
}

// syncStats zählt, was syncFiles übertragen hat.
type syncStats struct {
	Copied    int
	Bytes     int64
	Unchanged int
}

// pendingBytes ist, was syncFiles schreiben müsste.
func pendingBytes(src map[string]int64, dstRoot string) int64 {
	var n int64
	for rel, size := range src {
		st, err := os.Stat(filepath.Join(dstRoot, filepath.FromSlash(rel)))
		if err != nil || st.Size() != size {
			n += size
		}
	}
	return n
}

// syncFiles überträgt die Dateien von src nach dst, die dort fehlen oder
// sich unterscheiden. Löscht das Aufräumen eine Datei während des Laufs,
// wird sie übersprungen.
func syncFiles(ctx context.Context, srcRoot, dstRoot string, files map[string]int64) (syncStats, error) {
	var st syncStats
	tmpDir := filepath.Join(dstRoot, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return st, err
	}
	for _, rel := range copyOrder(files) {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		src := filepath.Join(srcRoot, filepath.FromSlash(rel))
		dst := filepath.Join(dstRoot, filepath.FromSlash(rel))
		if isPack(rel) {
			if fi, err := os.Stat(dst); err == nil && fi.Size() == files[rel] {
				st.Unchanged++
				continue
			}
		} else {
			same, err := sameContent(src, dst)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return st, err
			}
			if same {
				st.Unchanged++
				continue
			}
		}
		n, err := copyFile(src, dst, tmpDir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return st, fmt.Errorf("%s: %w", rel, err)
		}
		st.Copied++
		st.Bytes += n
	}
	return st, nil
}

// checkTarget prüft ein Ziel für Umzug oder Kopie: nicht im Datenordner,
// nicht im Repository und das Repository nicht darin.
func checkTarget(data, repoPath, target string) (string, error) {
	if target == "" {
		return "", errors.New("Ziel fehlt")
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	switch {
	case inside(data, abs):
		return "", errors.New("das Ziel darf nicht im Datenordner liegen")
	case inside(repoPath, abs), inside(abs, repoPath):
		return "", errors.New("Ziel und Repository dürfen nicht ineinander liegen")
	}
	return abs, nil
}

// targetRepo meldet, ob im Ziel dasselbe Repository liegt. Ein anderes
// Repository ist ein Fehler, ein Ordner mit fremden Dateien auch.
func targetRepo(c Config, abs string) (same bool, err error) {
	r, err := repo.Open(abs, nil)
	if err == nil {
		if r.ID() != c.ID {
			return false, fmt.Errorf("%w: in %s liegt das Repository %s", ErrWrongRepo, abs, r.ID())
		}
		return true, nil
	}
	if !errors.Is(err, repo.ErrNotRepo) {
		return false, err
	}
	entries, err := os.ReadDir(abs)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		// Reste einer abgebrochenen ersten Kopie sind erlaubt.
		switch e.Name() {
		case MarkerName, "packs", "snapshots", "keys", "tmp", copyStateFile:
			continue
		}
		return false, fmt.Errorf("%s ist nicht leer und enthält kein Repository", abs)
	}
	return false, nil
}

func checkSpace(abs string, need int64) error {
	dir := abs
	for {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	free, _, err := DiskSpace(dir)
	if err != nil {
		return nil // unbekannt: der Lauf scheitert dann beim Schreiben
	}
	if uint64(need) > free {
		return fmt.Errorf("im Ziel fehlt Platz: %s nötig, %s frei", GB(need), GB(int64(free)))
	}
	return nil
}

// MoveReport ist das Ergebnis eines Umzugs.
type MoveReport struct {
	From, To  string
	Repointed bool // im Ziel lag schon dasselbe Repository
	Copied    int
	Bytes     int64
}

// Move zieht das Repository nach target um (backup-repo move, I6). Liegt
// dort schon dasselbe Repository, etwa nach einem neuen Laufwerksbuchstaben
// oder weil die zweite Kopie F: ersetzt, wird nur der Pfad umgestellt und
// der Index neu aufgebaut. Sonst kopiert Move alle Dateien samt Karenz,
// gleicht in einem zweiten Durchgang nach und stellt dann um. Der alte
// Ordner bleibt liegen.
//
// Der Dienst sollte dabei angehalten sein: Was er nach dem zweiten
// Durchgang noch ins alte Repository schreibt, fehlt im neuen. Die Prüfung
// der Struktur trägt solche Packs nicht nach, die nächsten Läufe laden die
// Chunks neu hoch.
func Move(ctx context.Context, data, target string) (MoveReport, error) {
	maintMu.Lock()
	defer maintMu.Unlock()
	c, err := LoadConfig(data)
	if err != nil {
		return MoveReport{}, err
	}
	abs, err := checkTarget(data, c.Path, target)
	if err != nil {
		return MoveReport{}, err
	}
	rep := MoveReport{From: c.Path, To: abs}
	same, err := targetRepo(c, abs)
	if err != nil {
		return rep, err
	}
	if same {
		rep.Repointed = true
	} else {
		if _, err := openRepo(data, c); err != nil {
			return rep, fmt.Errorf("altes Repository: %w", err)
		}
		files, err := repoFiles(c.Path, true)
		if err != nil {
			return rep, err
		}
		if err := checkSpace(abs, pendingBytes(files, abs)); err != nil {
			return rep, err
		}
		if err := datadir.Protect(abs); err != nil {
			return rep, fmt.Errorf("Ziel schützen: %w", err)
		}
		for pass := 0; pass < 2; pass++ {
			if pass > 0 {
				if files, err = repoFiles(c.Path, true); err != nil {
					return rep, err
				}
			}
			st, err := syncFiles(ctx, c.Path, abs, files)
			rep.Copied += st.Copied
			rep.Bytes += st.Bytes
			if err != nil {
				return rep, err
			}
		}
	}
	if err := datadir.Protect(abs); err != nil {
		return rep, fmt.Errorf("Ziel schützen: %w", err)
	}
	moved := c
	moved.Path = abs
	if _, err := openRepo(data, moved); err != nil {
		return rep, err
	}
	if err := EnsureMarker(abs, MarkerRepo); err != nil {
		return rep, err
	}
	if rep.Repointed {
		// Das Ziel kann älter sein als der Index, etwa eine zweite Kopie.
		if err := os.Remove(filepath.Join(abs, copyStateFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rep, err
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err := os.Remove(p(data, IndexFile) + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return rep, err
			}
		}
	}
	moved.Copies = slices.DeleteFunc(slices.Clone(c.Copies), func(ci CopyInfo) bool { return inside(ci.Path, abs) && inside(abs, ci.Path) })
	return rep, saveConfig(data, moved)
}

// copyState ist der Zustand einer Kopie.
type copyState struct {
	Repo    string               `json:"repo"`
	Missing map[string]time.Time `json:"missing"` // fehlt auf F: seit
}

func loadCopyState(abs string) (copyState, error) {
	s := copyState{Missing: map[string]time.Time{}}
	b, err := os.ReadFile(filepath.Join(abs, copyStateFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", copyStateFile, err)
	}
	if s.Missing == nil {
		s.Missing = map[string]time.Time{}
	}
	return s, nil
}

func saveCopyState(abs string, s copyState) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(abs, copyStateFile), append(b, '\n'))
}

// CopyOptions steuern Copy.
type CopyOptions struct {
	Now           time.Time
	Delay         time.Duration // 0 heißt DefaultCopyDelay
	PurgeNow      bool          // ohne Verzögerung löschen (I21, DSGVO)
	ConfirmDelete int           // bestätigt so viele zu löschende Packs über der Bremse
}

// CopyReport ist das Ergebnis eines Kopierlaufs.
type CopyReport struct {
	To           string
	Copied       int
	Bytes        int64
	Unchanged    int
	Deleted      int // Dateien auf der Kopie gelöscht
	DeletedPacks int
	Freed        int64
	Waiting      int // fehlen auf F:, bleiben bis zum Ende der Verzögerung
	WaitingBytes int64
	Blocked      int // Packs, die die Bremse zurückhält
	Packs        int // Packs auf der Kopie danach
	PackBytes    int64
}

// Copy spiegelt das Repository nach target (backup-repo copy, I9, I21).
// Stände in der Karenz kommen nicht mit; was auf F: fehlt, bleibt auf der
// Kopie, bis es dort seit opt.Delay fehlt. Würde der Lauf mehr als 20 %
// der Packs der Kopie löschen, löscht er nichts und meldet ErrMassDelete,
// außer opt.ConfirmDelete nennt genau diese Zahl. Übertragen wird auch
// dann.
func Copy(ctx context.Context, data, target string, opt CopyOptions) (CopyReport, error) {
	maintMu.Lock()
	defer maintMu.Unlock()
	if opt.Delay == 0 {
		opt.Delay = DefaultCopyDelay
	}
	c, err := LoadConfig(data)
	if err != nil {
		return CopyReport{}, err
	}
	if _, err := openRepo(data, c); err != nil {
		return CopyReport{}, err
	}
	abs, err := checkTarget(data, c.Path, target)
	if err != nil {
		return CopyReport{}, err
	}
	rep := CopyReport{To: abs}
	vol, err := volumeOf(abs)
	if err != nil {
		return rep, fmt.Errorf("Volume des Ziels: %w", err)
	}
	if rv, err := volumeOf(c.Path); err == nil && rv == vol {
		return rep, errors.New("die Kopie darf nicht auf dem Volume des Repositorys liegen")
	}
	if _, err := targetRepo(c, abs); err != nil {
		return rep, err
	}
	if err := datadir.Protect(abs); err != nil {
		return rep, fmt.Errorf("Ziel schützen: %w", err)
	}
	if err := EnsureMarker(abs, MarkerCopy); err != nil {
		return rep, err
	}
	state, err := loadCopyState(abs)
	if err != nil {
		return rep, err
	}
	if state.Repo != "" && state.Repo != c.ID.String() {
		return rep, fmt.Errorf("%s gehört zur Kopie des Repositorys %s", copyStateFile, state.Repo)
	}
	state.Repo = c.ID.String()

	src, err := repoFiles(c.Path, false)
	if err != nil {
		return rep, err
	}
	dst, err := repoFiles(abs, false)
	if err != nil {
		return rep, err
	}

	// Was auf F: fehlt: Verzögerung, dann Bremse.
	var del []string
	packsOnCopy, delPacks := 0, 0
	for rel := range dst {
		if isPack(rel) {
			packsOnCopy++
		}
		if _, ok := src[rel]; ok || !(isPack(rel) || strings.HasPrefix(rel, "snapshots/")) {
			delete(state.Missing, rel)
			continue
		}
		since, ok := state.Missing[rel]
		if !ok {
			since = opt.Now
			state.Missing[rel] = since
		}
		if opt.PurgeNow || !opt.Now.Before(since.Add(opt.Delay)) {
			del = append(del, rel)
			if isPack(rel) {
				delPacks++
			}
		} else {
			rep.Waiting++
			rep.WaitingBytes += dst[rel]
		}
	}
	for rel := range state.Missing {
		if _, ok := dst[rel]; !ok {
			delete(state.Missing, rel)
		}
	}
	var blocked error
	if packsOnCopy > 0 && float64(delPacks) > massDeleteShare*float64(packsOnCopy) && opt.ConfirmDelete != delPacks {
		blocked = fmt.Errorf("%w: %d von %d Packs auf der Kopie; ist F: vollständig, mit -confirm-delete %d bestätigen", ErrMassDelete, delPacks, packsOnCopy, delPacks)
		rep.Blocked = delPacks
		for _, rel := range del {
			rep.Waiting++
			rep.WaitingBytes += dst[rel]
		}
		del = nil
	}
	slices.Sort(del)
	for _, rel := range del {
		if err := os.Remove(filepath.Join(abs, filepath.FromSlash(rel))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rep, err
		}
		delete(state.Missing, rel)
		rep.Deleted++
		rep.Freed += dst[rel]
		if isPack(rel) {
			rep.DeletedPacks++
		}
	}
	if err := saveCopyState(abs, state); err != nil {
		return rep, err
	}

	if err := checkSpace(abs, pendingBytes(src, abs)); err != nil {
		return rep, err
	}
	st, err := syncFiles(ctx, c.Path, abs, src)
	rep.Copied, rep.Bytes, rep.Unchanged = st.Copied, st.Bytes, st.Unchanged
	if err != nil {
		return rep, err
	}
	after, err := repoFiles(abs, false)
	if err != nil {
		return rep, err
	}
	for rel, size := range after {
		if isPack(rel) {
			rep.Packs++
			rep.PackBytes += size
		}
	}

	info := CopyInfo{Path: abs, Volume: vol, Last: opt.Now.UTC(), Packs: rep.Packs, Bytes: rep.PackBytes}
	c, err = LoadConfig(data)
	if err != nil {
		return rep, err
	}
	i := slices.IndexFunc(c.Copies, func(ci CopyInfo) bool { return ci.Volume == vol && strings.EqualFold(ci.Path, abs) })
	if i >= 0 {
		c.Copies[i] = info
	} else {
		c.Copies = append(c.Copies, info)
	}
	if err := saveConfig(data, c); err != nil {
		return rep, err
	}
	return rep, blocked
}
