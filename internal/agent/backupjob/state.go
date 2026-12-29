package backupjob

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Dateien der lokalen Kopie im Zustandsordner (I22). Der Ordner liegt im
// Datenordner des Agents, nur für SYSTEM lesbar; er enthält Pfade und
// Chunk-Hashes, keine Dateiinhalte.
const (
	lastManifest = "last.manifest"
	lastMeta     = "last.json"
	tmpManifest  = "manifest.tmp"
	// runMeta beschreibt den Lauf, der tmpManifest schreibt. Endet er ohne
	// Stand, macht der nächste daraus resumeManifest und resumeMeta.
	runMeta        = "run.json"
	resumeManifest = "resume.manifest"
	resumeMeta     = "resume.json"
)

// resumeMaxAge: Ältere Reste nutzt der Lauf nicht. So lange behält der Server
// auch die Chunks eines nicht abgeschlossenen Laufs (repo.PendingMaxAge).
const resumeMaxAge = 30 * 24 * time.Hour

// Meta beschreibt die lokale Kopie des letzten Manifests.
type Meta struct {
	Snapshot string    `json:"snapshot"`
	SHA256   string    `json:"sha256"`
	Created  time.Time `json:"created"`
	// FullRead ist der Zeitpunkt des letzten Laufs, der alle Dateien neu
	// gelesen hat.
	FullRead time.Time `json:"full_read"`
	// Microsoft sind die Einträge der Listen von Microsoft beim letzten
	// Lauf, damit neue im Bericht auffallen.
	Microsoft []string `json:"microsoft"`
}

func loadMeta(dir string) (Meta, error) {
	var m Meta
	b, err := os.ReadFile(filepath.Join(dir, lastMeta))
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

// openPrev öffnet die lokale Kopie, wenn ihr SHA-256 zu dem passt, den der
// Server zu Beginn nennt. Sonst liefert es nil; der Lauf liest dann alles
// neu, lädt über den Abgleich aber kaum etwas hoch.
func openPrev(dir, want string, pc backup.ID) (*os.File, *manifest.Reader, error) {
	if want == "" {
		return nil, nil, errors.New("Server kennt keinen letzten Stand")
	}
	f, err := os.Open(filepath.Join(dir, lastManifest))
	if err != nil {
		return nil, nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		f.Close()
		return nil, nil, errors.New("lokale Kopie passt nicht zum letzten Stand des Servers")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	r, err := manifest.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if r.Header().PC != pc {
		f.Close()
		return nil, nil, errors.New("lokale Kopie gehört zu einem anderen PC")
	}
	return f, r, nil
}

// commitState legt das neue Manifest als lokale Kopie ab: erst die Datei,
// dann die Beschreibung, beide mit fsync.
func commitState(dir string, m Meta) error {
	if err := os.Rename(filepath.Join(dir, tmpManifest), filepath.Join(dir, lastManifest)); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeSync(filepath.Join(dir, lastMeta), b)
}

func writeSync(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RunInfo beschreibt einen Lauf ohne Stand, der sich fortsetzen lässt. Sein
// Manifest ist nur bis zum Abbruch geschrieben. Einträge darin sind trotzdem
// verlässlich: Eine Datei steht erst dort, wenn der Server alle ihre Chunks
// bestätigt hat, und der nächste Lauf gleicht sie wie immer ab.
type RunInfo struct {
	// Base ist der SHA-256 des letzten Stands beim Server, leer ohne. Gibt es
	// inzwischen einen anderen, sind die Reste überholt.
	Base string `json:"base"`
	// Full: Der Lauf liest alles neu (I22) und übernimmt nichts aus dem
	// letzten Stand.
	Full bool `json:"full"`
	// Since ist der Beginn des ersten Laufs, dessen Dateien hier noch
	// stehen.
	Since time.Time `json:"since"`
}

func loadRunInfo(path string) (RunInfo, error) {
	var i RunInfo
	b, err := os.ReadFile(path)
	if err != nil {
		return i, err
	}
	err = json.Unmarshal(b, &i)
	return i, err
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return st.Size()
}

// keepInterrupted hebt das Manifest eines Laufs ohne Stand auf, bevor ein
// neuer Lauf es überschreibt. Das geschieht erst jetzt und nicht beim Abbruch,
// damit es auch nach einem Stromausfall wirkt. Kam der Lauf weniger weit als
// der vorher abgebrochene, bleibt dessen Manifest.
func keepInterrupted(dir string) error {
	run, tmp := filepath.Join(dir, runMeta), filepath.Join(dir, tmpManifest)
	kept, keptMeta := filepath.Join(dir, resumeManifest), filepath.Join(dir, resumeMeta)
	info, err := loadRunInfo(run)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.Join(err, os.Remove(run))
	}
	old, err := loadRunInfo(keptMeta)
	if err == nil && old.Base == info.Base && (old.Full || !info.Full) && fileSize(kept) > fileSize(tmp) {
		return os.Remove(run)
	}
	// Die Beschreibung geht zuerst und kommt zuletzt: Ohne sie gilt das
	// Manifest nicht.
	if err := os.Remove(keptMeta); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, kept); err != nil {
		return errors.Join(err, os.Remove(run))
	}
	return os.Rename(run, keptMeta)
}

// dropResume löscht die Reste abgebrochener Läufe.
func dropResume(dir string) {
	for _, n := range []string{runMeta, resumeMeta, resumeManifest} {
		os.Remove(filepath.Join(dir, n))
	}
}

// openResume öffnet das Manifest eines abgebrochenen Laufs, wenn der neue
// Lauf darauf aufbauen darf, und löscht es sonst. Ein Lauf, der alles neu
// lesen soll, übernimmt nur aus einem, der das auch sollte.
func openResume(dir, base string, pc backup.ID, full bool, now time.Time) (*os.File, *manifest.Reader, RunInfo, error) {
	info, err := loadRunInfo(filepath.Join(dir, resumeMeta))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, info, err
	}
	fail := func(err error) (*os.File, *manifest.Reader, RunInfo, error) {
		dropResume(dir)
		return nil, nil, RunInfo{}, err
	}
	switch age := now.Sub(info.Since); {
	case err != nil:
		return fail(err)
	case info.Base != base:
		return fail(errors.New("inzwischen gibt es einen anderen Stand"))
	case full && !info.Full:
		return fail(errors.New("dieser Lauf liest alles neu"))
	case age < 0 || age > resumeMaxAge:
		return fail(errors.New("zu alt"))
	}
	f, err := os.Open(filepath.Join(dir, resumeManifest))
	if err != nil {
		return fail(err)
	}
	r, err := manifest.NewReader(f)
	if err == nil && r.Header().PC != pc {
		err = errors.New("gehört zu einem anderen PC")
	}
	if err != nil {
		f.Close()
		return fail(err)
	}
	return f, r, info, nil
}

// prevCursor geht das vorige Manifest in derselben Reihenfolge durch, in der
// der Lauf die Einträge schreibt: Tiefensuche, Geschwister nach Namen
// sortiert. Damit ist die Folge der Pfade lexikografisch geordnet, und ein
// Durchgang genügt, ohne das Manifest im Speicher zu halten.
type prevCursor struct {
	r     *manifest.Reader
	nodes map[uint64]node
	cur   manifest.Entry
	path  []string
	ok    bool
	err   error
}

type node struct {
	parent uint64
	name   string
}

func newPrevCursor(r *manifest.Reader) *prevCursor {
	c := &prevCursor{r: r, nodes: map[uint64]node{}, ok: true}
	c.advance()
	return c
}

func (c *prevCursor) advance() {
	e, err := c.r.Next()
	if err != nil {
		if !errors.Is(err, io.EOF) {
			c.err = err
		}
		c.ok = false
		return
	}
	c.cur = e
	c.path = c.path[:0]
	if e.Kind != manifest.Volume {
		c.path = c.pathOf(e.Parent, c.path)
	}
	c.path = append(c.path, e.Name)
	if e.IsContainer() {
		c.nodes[e.ID] = node{e.Parent, e.Name}
	}
}

func (c *prevCursor) pathOf(id uint64, buf []string) []string {
	var rev []string
	for id != 0 {
		n, ok := c.nodes[id]
		if !ok {
			break
		}
		rev = append(rev, n.name)
		id = n.parent
	}
	for i := len(rev) - 1; i >= 0; i-- {
		buf = append(buf, rev[i])
	}
	return buf
}

// Seek liefert den Eintrag mit genau diesem Pfad, wenn es ihn gab. Die
// Pfade der Aufrufe müssen aufsteigen.
func (c *prevCursor) Seek(path []string) (manifest.Entry, bool) {
	if c == nil {
		return manifest.Entry{}, false
	}
	for c.ok {
		switch d := comparePath(c.path, path); {
		case d < 0:
			c.advance()
		case d == 0:
			return c.cur, true
		default:
			return manifest.Entry{}, false
		}
	}
	return manifest.Entry{}, false
}

func comparePath(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return len(a) - len(b)
}
