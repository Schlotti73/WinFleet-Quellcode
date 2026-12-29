package restorejob

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Modus original (S8, S17): zurück an den alten Ort, nur mit dem lokalen
// Vermerk aus restore-allow.
//
// Vorhandenes bleibt immer. Liegt am Ziel etwas anderes, kommt die gesicherte
// Fassung nach WinFleet-Wiederherstellung, wie im Modus ordner. Dorthin geht
// auch, was nicht an seinen alten Ort gehört (Windows, Programme, der Agent
// selbst) oder dessen Laufwerk es hier nicht gibt.
//
// SYSTEM schreibt hier in Ordner, die ein Nutzer ändern kann. Jeder Ordner
// wird deshalb einzeln über den offenen übergeordneten geöffnet (os.Root) und
// darf keine Verknüpfung sein; ein untergeschobener Verweis führt so nie an
// einen fremden Ort.

// Home sind die Angaben dieses PCs für den Modus original.
type Home struct {
	// Allowed liefert die Zuordnung der Profile aus dem Vermerk (alter
	// Ordner in Kleinbuchstaben, neuer Ordner); ok falsch: kein gültiger
	// Vermerk.
	Allowed func() (users map[string]string, ok bool, err error)
	// Volume liefert zum Laufwerk aus dem Stand ("C:") seine Wurzel hier;
	// nur feste Laufwerke.
	Volume func(label string) (root string, ok bool)
	// System ist das Laufwerk von Windows ("C:").
	System string
	// Profiles nennt die Profilordner unter \Users.
	Profiles func() ([]string, error)
	// Stamp setzt Änderungszeit und Attribute der offenen Datei; nil: nur
	// die Zeit.
	Stamp func(f *os.File, e manifest.Entry) error
}

// tempName ist die angefangene Datei im Zielordner. Sie entsteht dort, damit
// sie die Rechte des Ordners erbt.
const tempName = ".winfleet-wiederherstellung.tmp"

// allowedEvery: So oft prüft ein laufender Auftrag den Vermerk erneut.
const allowedEvery = time.Minute

type class int

const (
	atHome  class = iota // an den alten Ort
	aside                // nach WinFleet-Wiederherstellung
	omitted              // nicht zurückgeschrieben
)

// spot ist der Platz eines Eintrags im Modus original.
type spot struct {
	class class
	up    *spot
	vol   *spot
	name  string // in up, bei Profilen der neue Ordner
	path  string // zum Anzeigen und Messen, nie zum Schreiben
	depth int    // 0: Volume
	rel   [3]string
	must  bool // muss schon da sein: Volume und Profilordner

	root    *os.Root // offen, solange darin geschrieben wird
	created bool
	mtime   int64
}

// Warum ein Teil nicht an den alten Ort kommt; gemeldet wird nur sein
// oberster Ordner.
type reason struct {
	failed bool // ein Fehler, den der Admin beheben kann
	text   string
}

// Ordner im Systemlaufwerk, die Windows, den Programmen oder dem Agent
// gehören.
var systemDirs = map[string]bool{"windows": true, "windows.old": true, "program files": true, "program files (x86)": true,
	"recovery": true, "perflogs": true, "system volume information": true, strings.ToLower(FolderName): true}

var systemData = map[string]bool{"microsoft": true, "packages": true, "package cache": true, "wus": true}

// shortName passt auf Kurznamen wie PROGRA~1. Die Sicherung schreibt nur
// lange Namen; ein Kurzname in der Liste käme sonst an systemDirs vorbei nach
// Program Files.
var shortName = regexp.MustCompile(`~[0-9]`)

// place bestimmt den Platz eines Eintrags. chosen meldet den Eintrag des
// Auftrags, above die Ordner darüber.
func (x *run) place(up *spot, e manifest.Entry, name string, chosen, above bool) (*spot, *reason) {
	if up == nil {
		s := &spot{class: aside, name: name, path: name, must: true}
		s.vol = s
		root, ok := x.Home.Volume(e.Label)
		if !ok {
			return s, &reason{text: "festes Laufwerk " + name + " gibt es auf diesem PC nicht"}
		}
		s.class, s.path = atHome, root
		return s, nil
	}
	s := &spot{class: up.class, up: up, vol: up.vol, name: name, depth: up.depth + 1, rel: up.rel, mtime: e.ModTime}
	defer func() { s.path = filepath.Join(up.path, s.name) }()
	if s.depth <= len(s.rel) {
		s.rel[s.depth-1] = strings.ToLower(name)
	}
	if s.class != atHome {
		return s, nil
	}
	to := func(c class, failed bool, text string) (*spot, *reason) {
		s.class = c
		return s, &reason{failed, text}
	}
	if manifest.SafeName(name) != name {
		return to(aside, false, "Name unter Windows nicht möglich")
	}
	rel := s.rel
	if s.depth == 1 && (strings.HasPrefix(rel[0], "$") || rel[0] == "system volume information") {
		return to(aside, false, "gehört dem Dateisystem")
	}
	if !strings.EqualFold(up.vol.name, x.Home.System) {
		return s, nil
	}
	switch {
	case s.depth <= 2 && rel[0] != "users" && shortName.MatchString(name):
		return to(aside, false, "Kurzname, könnte einen Ordner von Windows meinen")
	case s.depth == 1 && systemDirs[rel[0]], s.depth == 2 && rel[0] == "programdata" && systemData[rel[1]]:
		return to(aside, false, "gehört Windows oder den Programmen")
	case rel[0] != "users" || s.depth < 2 || rel[1] == "public":
	case s.depth == 2 && e.Kind == manifest.Dir:
		if rel[1] == "default" {
			return to(aside, false, "gehört Windows oder den Programmen")
		}
		target, ok := x.users[rel[1]]
		if !ok {
			return to(omitted, true, "kein Profil "+name+" auf diesem PC; der Nutzer muss sich erst einmal anmelden, oder der Vermerk ordnet sein neues Profil zu (winfleet-agent restore-allow -user "+name+"=<Ordner>)")
		}
		s.name, s.must = target, true
	case s.depth == 3 && rel[2] == "appdata" && e.Kind == manifest.Dir && !chosen && !above:
		return to(omitted, false, "AppData nur auf Wunsch, dazu einen Ordner darin wählen")
	case s.depth == 3 && e.Kind != manifest.Dir && strings.HasPrefix(rel[2], "ntuser"):
		return to(omitted, false, "Registry des alten Profils")
	}
	return s, nil
}

// prepareHome prüft den Vermerk und ordnet die Profile zu.
func (x *run) prepareHome() error {
	if x.Home == nil {
		return fail(protocol.ErrCodeNotImplemented, "Modus original in diesem Agent nicht verfügbar")
	}
	mapped, err := x.checkAllowed()
	if err != nil {
		return err
	}
	list, err := x.Home.Profiles()
	if err != nil {
		return fail("internal", "Profile lesen: %w", err)
	}
	x.users = map[string]string{}
	have := map[string]string{}
	for _, p := range list {
		have[strings.ToLower(p)] = p
	}
	// Ein Profil ist entweder zugeordnet oder heißt gleich. Ist es schon Ziel
	// einer Zuordnung, bekommt es nicht auch noch das gleichnamige alte.
	taken := map[string]bool{}
	for old, to := range mapped {
		if p, ok := have[strings.ToLower(to)]; ok {
			x.users[strings.ToLower(old)] = p
			taken[strings.ToLower(to)] = true
		}
	}
	for k, p := range have {
		_, done := mapped[k]
		if !done && !taken[k] {
			x.users[k] = p
		}
	}
	return nil
}

func (x *run) checkAllowed() (map[string]string, error) {
	users, ok, err := x.Home.Allowed()
	if err != nil {
		return nil, fail(protocol.ErrCodeRestoreNotAllowed, "Vermerk nicht lesbar: %w", err)
	}
	if !ok {
		return nil, fail(protocol.ErrCodeRestoreNotAllowed, "kein gültiger Vermerk an diesem PC; als Administrator winfleet-agent restore-allow ausführen")
	}
	x.checked = time.Now()
	return users, nil
}

// stillAllowed prüft den Vermerk während des Laufs erneut.
func (x *run) stillAllowed() error {
	if !x.original || time.Since(x.checked) < allowedEvery {
		return nil
	}
	_, err := x.checkAllowed()
	return err
}

var errNotDir = errors.New("dort liegt kein Ordner")

// openDir öffnet den Ordner eines Platzes und legt ihn an, wenn er fehlt.
// Offen bleiben nur er und die Ordner darüber.
func (x *run) openDir(s *spot) (*os.Root, error) {
	if s.root != nil {
		x.closeDirs(s)
		return s.root, nil
	}
	var r *os.Root
	if s.up == nil {
		x.closeDirs(nil)
		var err error
		if r, err = os.OpenRoot(s.path); err != nil {
			return nil, err
		}
	} else {
		up, err := x.openDir(s.up)
		if err != nil {
			return nil, err
		}
		fi, err := up.Lstat(s.name)
		if errors.Is(err, fs.ErrNotExist) && !s.must {
			if err := up.Mkdir(s.name, 0o777); err != nil {
				return nil, err
			}
			s.created = true
			x.data.Dirs++
			fi, err = up.Lstat(s.name)
		}
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, errNotDir
		}
		if r, err = up.OpenRoot(s.name); err != nil {
			return nil, err
		}
		// Zwischen Prüfen und Öffnen getauscht?
		if real, err := r.Stat("."); err != nil || !os.SameFile(fi, real) {
			r.Close()
			return nil, errNotDir
		}
	}
	s.root = r
	x.open = append(x.open, s)
	return r, nil
}

// closeDirs schließt alle offenen Ordner unterhalb von keep. Neu angelegte
// bekommen dabei ihre Zeit, weil jede Datei darin sie geändert hat.
func (x *run) closeDirs(keep *spot) {
	for len(x.open) > 0 {
		s := x.open[len(x.open)-1]
		if s == keep {
			return
		}
		s.root.Close()
		s.root = nil
		x.open = x.open[:len(x.open)-1]
		if s.created && s.mtime != 0 && s.up != nil && s.up.root != nil {
			t := time.Unix(0, s.mtime)
			s.up.root.Chtimes(s.name, t, t)
		}
	}
}

// homeDir sorgt für einen Ordner am alten Ort. Geht das nicht, kommt alles
// darunter nach WinFleet-Wiederherstellung.
func (x *run) homeDir(s *spot, src, dst string) {
	_, err := x.openDir(s)
	if err == nil {
		return
	}
	if s.must {
		s.class = omitted
		x.failed(src, err)
		return
	}
	s.class = aside
	note(&x.data.Aside, &x.data.AsideCount, src+" → "+dst+": "+err.Error())
}

// homeFile schreibt eine Datei an den alten Ort, oder daneben, wenn dort
// schon etwas anderes liegt.
func (x *run) homeFile(e manifest.Entry, s *spot, src, dst string) error {
	dir, err := x.openDir(s.up)
	if err != nil {
		return errFile{err}
	}
	why := "dort liegt schon etwas anderes"
	fi, err := dir.Lstat(s.name)
	switch {
	case err == nil:
		same, err := sameContent(func() (*os.File, error) { return dir.Open(s.name) }, fi, e)
		if same && err == nil {
			x.data.Existing++
			return nil
		}
		if err != nil {
			why = err.Error()
		}
	case errors.Is(err, fs.ErrNotExist):
		err := x.create(dir, s.name, e)
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		// Inzwischen hat jemand die Datei angelegt.
	default:
		why = err.Error()
	}
	if err := x.asideFile(e, dst); err != nil {
		return err
	}
	note(&x.data.Aside, &x.data.AsideCount, src+" → "+dst+": "+why)
	return nil
}

func (x *run) asideFile(e manifest.Entry, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return errFile{err}
	}
	return x.file(e, dst)
}

// create legt eine neue Datei an. Der Name kommt per Hardlink dazu: Anders
// als Umbenennen ersetzt das nie eine Datei, die inzwischen dort liegt.
func (x *run) create(dir *os.Root, name string, e manifest.Entry) error {
	if fi, err := dir.Lstat(tempName); err == nil && fi.Mode().IsRegular() {
		dir.Remove(tempName) // Rest eines Abbruchs
	}
	f, err := dir.OpenFile(tempName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
	if errors.Is(err, fs.ErrExist) {
		return errFile{errors.New(tempName + " lässt sich nicht ersetzen")}
	}
	if err != nil {
		return errFile{err}
	}
	loaded, err := x.fill(f, e, -1)
	if err == nil && x.Home.Stamp != nil {
		if serr := x.Home.Stamp(f, e); serr != nil {
			x.Log.Debug("Restore: Zeit und Attribute nicht gesetzt", "err", serr)
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		dir.Remove(tempName)
		return err
	}
	if x.Home.Stamp == nil && e.ModTime != 0 {
		t := time.Unix(0, e.ModTime)
		dir.Chtimes(tempName, t, t)
	}
	err = dir.Link(tempName, name)
	dir.Remove(tempName)
	switch {
	case errors.Is(err, fs.ErrExist):
		return fs.ErrExist
	case err != nil:
		return errFile{err}
	}
	x.data.Files++
	x.data.Bytes += e.Size
	x.data.Loaded += loaded
	return nil
}
