package restorejob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// homeRig ist ein PC mit C: in einem Testordner; D: gibt es nicht.
type homeRig struct {
	*Runner
	c     string // steht für C:\
	users map[string]string
	ok    bool
}

func newHome(t *testing.T, f *fakeSource, profiles ...string) *homeRig {
	h := &homeRig{Runner: newRunner(t, f), c: filepath.Join(t.TempDir(), "c"), ok: true}
	for _, p := range profiles {
		if err := os.MkdirAll(filepath.Join(h.c, "Users", p), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	h.Home = &Home{
		Allowed:  func() (map[string]string, bool, error) { return h.users, h.ok, nil },
		Volume:   func(l string) (string, bool) { return h.c, l == "C:" },
		System:   "C:",
		Profiles: func() ([]string, error) { return profiles, nil },
		Stamp:    Stamp,
	}
	return h
}

func (h *homeRig) run(entry uint64) (protocol.RestoreData, error) {
	p := params(entry)
	p.Mode = protocol.RestoreOriginal
	return h.Run(context.Background(), job, p)
}

func (h *homeRig) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.c, path))
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o666); err != nil {
		t.Fatal(err)
	}
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
}

var old = time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

// profileList: C:\Users mit anna (alles Mögliche) und bernd, C:\Windows,
// C:\Daten, C:\ProgramData und D:. Wie vom Server kommen nur die Ordner bis
// zum Eintrag entry und alles darunter.
func profileList(t *testing.T, f *fakeSource, entry uint64) {
	dir := func(id, parent uint64, name string) manifest.Entry {
		return manifest.Entry{ID: id, Parent: parent, Kind: manifest.Dir, Name: name, ModTime: old.UnixNano()}
	}
	file := func(id, parent uint64, name string) manifest.Entry {
		return manifest.Entry{ID: id, Parent: parent, Kind: manifest.File, Name: name, ModTime: old.UnixNano()}
	}
	hidden := file(13, 12, "desktop.ini")
	hidden.Attr = windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_READONLY
	content := map[uint64][]byte{}
	for id, s := range map[uint64]string{11: "hive", 13: "ini", 14: "Brief", 15: "Vertrag", 18: "mail", 21: "bernd", 31: "dll", 42: "Plan", 53: "zert", 55: "app", 61: "platte"} {
		content[id] = []byte(s)
	}
	all := []manifest.Entry{
		{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		dir(2, 1, "Users"),
		dir(10, 2, "Anna"),
		file(11, 10, "NTUSER.DAT"),
		dir(12, 10, "Dokumente"),
		hidden,
		file(14, 12, "brief.txt"),
		file(15, 12, "vertrag.txt"),
		{ID: 16, Parent: 12, Kind: manifest.Hardlink, Name: "zweitname.txt", Link: 14},
		dir(17, 10, "AppData"),
		file(18, 17, "mail.ost"),
		dir(20, 2, "bernd"),
		file(21, 20, "b.txt"),
		dir(30, 1, "Windows"),
		file(31, 30, "x.dll"),
		dir(40, 1, "Daten"),
		dir(41, 40, "leer"),
		file(42, 40, "plan.txt"),
		dir(50, 1, "ProgramData"),
		dir(51, 50, "wus"),
		file(53, 51, "agent.crt"),
		dir(54, 50, "Firma"),
		file(55, 54, "app.cfg"),
		{ID: 60, Kind: manifest.Volume, Name: "Volume{def}", Label: "D:"},
		file(61, 60, "d.txt"),
	}
	up := map[uint64]uint64{}
	for _, e := range all {
		up[e.ID] = e.Parent
	}
	below := func(id, top uint64) bool {
		for ; id != 0; id = up[id] {
			if id == top {
				return true
			}
		}
		return false
	}
	var part []manifest.Entry
	for _, e := range all {
		if below(e.ID, entry) || below(entry, e.ID) {
			part = append(part, e)
		}
	}
	build(t, f, content, part...)
}

func TestOriginalWholeVolume(t *testing.T) {
	f := &fakeSource{}
	profileList(t, f, 1)
	h := newHome(t, f, "anna.schmidt", "carla")
	h.users = map[string]string{"anna": "Anna.Schmidt"}
	write(t, filepath.Join(h.c, `Users\anna.schmidt\Dokumente\vertrag.txt`), "neuer Vertrag")

	d, err := h.run(1)
	// bernd hat kein Profil: gemeldet, der Rest geht weiter.
	if code(err) != protocol.ErrCodeRestoreIncomplete || d.FailedCount != 1 || !strings.Contains(d.Failed[0], "kein Profil bernd") {
		t.Fatalf("%v %+v", err, d)
	}
	docs := `Users\anna.schmidt\Dokumente\`
	for p, want := range map[string]string{docs + "brief.txt": "Brief", docs + "zweitname.txt": "Brief", docs + "vertrag.txt": "neuer Vertrag",
		`Daten\plan.txt`: "Plan", `ProgramData\Firma\app.cfg`: "app"} {
		if got := h.read(t, p); got != want {
			t.Errorf("%s: %q, erwartet %q", p, got, want)
		}
	}
	for _, p := range []string{`Users\bernd`, `Users\Anna`, `Users\anna.schmidt\AppData`, `Users\anna.schmidt\NTUSER.DAT`, `Windows`, `ProgramData\wus`} {
		if _, err := os.Lstat(filepath.Join(h.c, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s angelegt: %v", p, err)
		}
	}
	// Vertrag, Windows und wus daneben; AppData und NTUSER.DAT ausgelassen.
	base := filepath.Join(h.Root, snapID.String(), "C")
	for p, want := range map[string]string{`Users\Anna\Dokumente\vertrag.txt`: "Vertrag", `Windows\x.dll`: "dll", `ProgramData\wus\agent.crt`: "zert"} {
		if b, err := os.ReadFile(filepath.Join(base, p)); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	if d.AsideCount != 3 || d.OmittedCount != 2 || d.Files != 8 {
		t.Errorf("%+v", d)
	}

	// Zeit und Attribute; kein Rest der angefangenen Dateien.
	fi, err := os.Lstat(filepath.Join(h.c, docs, "desktop.ini"))
	if err != nil || !fi.ModTime().Equal(old) {
		t.Errorf("Zeit: %v %v", fi, err)
	}
	p, _ := windows.UTF16PtrFromString(filepath.Join(h.c, docs, "desktop.ini"))
	if a, _ := windows.GetFileAttributes(p); a&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM) != windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM {
		t.Errorf("Attribute %#x", a)
	}
	if fi, err = os.Lstat(filepath.Join(h.c, `Daten\leer`)); err != nil || !fi.ModTime().Equal(old) {
		t.Errorf("Ordnerzeit: %v %v", fi, err)
	}
	filepath.WalkDir(h.c, func(p string, _ os.DirEntry, _ error) error {
		if filepath.Base(p) == tempName {
			t.Errorf("Rest %s", p)
		}
		return nil
	})

	// Noch einmal: alles schon da.
	if d, _ = h.run(1); d.Files != 0 || d.Existing != 8 {
		t.Errorf("zweiter Lauf: %+v", d)
	}
}

func TestOriginalChoice(t *testing.T) {
	f := &fakeSource{}
	profileList(t, f, 17)
	h := newHome(t, f, "anna")
	// Ein Ordner in AppData, ausdrücklich gewählt.
	if d, err := h.run(17); err != nil || d.Files != 1 || h.read(t, `Users\anna\AppData\mail.ost`) != "mail" {
		t.Errorf("AppData gewählt: %v %+v", err, d)
	}
	// Das Laufwerk D: gibt es nicht.
	profileList(t, f, 60)
	d, err := h.run(60)
	if err != nil || d.AsideCount != 1 || d.Files != 1 {
		t.Errorf("fehlendes Laufwerk: %v %+v", err, d)
	}
	if b, err := os.ReadFile(filepath.Join(h.Root, snapID.String(), "D", "d.txt")); err != nil || string(b) != "platte" {
		t.Errorf("D: %q %v", b, err)
	}
	// Zugeordnet auf ein Profil, das es nicht gibt: nicht anlegen.
	profileList(t, f, 12)
	h.users = map[string]string{"anna": "fehlt"}
	if d, err = h.run(12); code(err) != protocol.ErrCodeRestoreIncomplete || d.Files != 0 {
		t.Errorf("fehlendes Zielprofil: %v %+v", err, d)
	}
}

func TestOriginalNeedsAllow(t *testing.T) {
	f := &fakeSource{}
	profileList(t, f, 12)
	h := newHome(t, f, "anna")
	h.ok = false
	if _, err := h.run(12); code(err) != protocol.ErrCodeRestoreNotAllowed || f.lists != 0 {
		t.Errorf("ohne Vermerk: %v, %d Abrufe", err, f.lists)
	}
	h.Home = nil
	if _, err := h.run(12); code(err) != protocol.ErrCodeNotImplemented {
		t.Errorf("ohne Home: %v", err)
	}
}

// Ein Nutzer schiebt eine Verknüpfung unter, um SYSTEM an einen fremden Ort
// schreiben zu lassen.
func TestOriginalFollowsNoLinks(t *testing.T) {
	f := &fakeSource{}
	profileList(t, f, 12)
	victim := t.TempDir()
	empty := func(where string) {
		t.Helper()
		if l, _ := os.ReadDir(victim); len(l) != 0 {
			t.Errorf("%s: in den fremden Ordner geschrieben: %v", where, l)
		}
	}

	h := newHome(t, f, "anna")
	junction(t, filepath.Join(h.c, `Users\anna\Dokumente`), victim)
	d, err := h.run(12)
	if err != nil || d.AsideCount != 1 || d.Files != 4 {
		t.Errorf("Junction statt Ordner: %v %+v", err, d)
	}
	empty("Ordner")

	// Das Profil selbst: nichts schreiben, auch nicht daneben.
	h = newHome(t, f, "carla")
	h.users = map[string]string{"anna": "anna"}
	h.Home.Profiles = func() ([]string, error) { return []string{"anna"}, nil }
	junction(t, filepath.Join(h.c, `Users\anna`), victim)
	if d, err = h.run(12); code(err) != protocol.ErrCodeRestoreIncomplete || d.Files != 0 {
		t.Errorf("Junction statt Profil: %v %+v", err, d)
	}
	empty("Profil")

	// Mitten im Lauf getauscht: Der schon offene Ordner bleibt der alte.
	h = newHome(t, f, "anna")
	docs := filepath.Join(h.c, `Users\anna\Dokumente`)
	n := 0
	chunks := f.chunks
	f.chunk = func(hash backup.Hash) ([]byte, error) {
		if n++; n == 2 {
			if os.Rename(docs, docs+".weg") == nil {
				junction(t, docs, victim)
			}
		}
		return chunks[hash], nil
	}
	if _, err = h.run(12); err != nil {
		t.Logf("Tausch: %v", err)
	}
	empty("Tausch")
}

// Bedarf zählt je Laufwerk nur, was fehlt.
func TestOriginalSpace(t *testing.T) {
	f := &fakeSource{}
	big := bytes.Repeat([]byte("x"), 3<<20)
	build(t, f, map[uint64][]byte{3: big}, manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Daten"}, manifest.Entry{ID: 3, Parent: 2, Kind: manifest.File, Name: "g.bin"})
	h := newHome(t, f)
	h.Free = func(string) (uint64, error) { return 2 << 20, nil }
	if _, err := h.run(2); code(err) != protocol.ErrCodeBackupNoSpace {
		t.Errorf("zu wenig Platz: %v", err)
	}
	write(t, filepath.Join(h.c, `Daten\g.bin`), string(big))
	if d, err := h.run(2); err != nil || d.Existing != 1 {
		t.Errorf("schon da: %v %+v", err, d)
	}
}

// Der erste Name eines Hardlinks liegt in einem ausgelassenen Teil: Der
// zweite bekommt trotzdem seinen Inhalt.
func TestOriginalLinkToOmitted(t *testing.T) {
	f := &fakeSource{}
	build(t, f, map[uint64][]byte{5: []byte("Inhalt")},
		manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
		manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: "Users"},
		manifest.Entry{ID: 3, Parent: 2, Kind: manifest.Dir, Name: "anna"},
		manifest.Entry{ID: 4, Parent: 3, Kind: manifest.Dir, Name: "AppData"},
		manifest.Entry{ID: 5, Parent: 4, Kind: manifest.File, Name: "a.txt"},
		manifest.Entry{ID: 6, Parent: 3, Kind: manifest.Hardlink, Name: "b.txt", Link: 5})
	h := newHome(t, f, "anna")
	if d, err := h.run(3); err != nil || d.Files != 1 || h.read(t, `Users\anna\b.txt`) != "Inhalt" {
		t.Errorf("%v %+v", err, d)
	}
}

// Der Vermerk läuft mitten im Lauf ab.
func TestOriginalAllowEnds(t *testing.T) {
	f := &fakeSource{}
	profileList(t, f, 12)
	h := newHome(t, f, "anna")
	x := &run{Runner: h.Runner, original: true, checked: time.Now()}
	h.ok = false
	if err := x.stillAllowed(); err != nil {
		t.Errorf("gerade geprüft: %v", err)
	}
	x.checked = time.Now().Add(-2 * allowedEvery)
	if err := x.stillAllowed(); code(err) != protocol.ErrCodeRestoreNotAllowed {
		t.Errorf("abgelaufen: %v", err)
	}
}

// Eine gefälschte Liste nennt geschützte Ordner anders: Nichts davon kommt an
// den alten Ort.
func TestOriginalProtectedNames(t *testing.T) {
	for _, names := range [][2]string{{"PROGRA~1", "x"}, {"WINDOWS", "x"}, {"Windows.", "x"}, {"windows ", "x"}, {"$Recycle.Bin", "x"},
		{"ProgramData", "MICROS~1"}, {"PROGRA~3", "wus"}, {"programdata", "WUS"}, {"Users", "Default"}} {
		f := &fakeSource{}
		build(t, f, map[uint64][]byte{4: []byte("x")},
			manifest.Entry{ID: 1, Kind: manifest.Volume, Name: "Volume{abc}", Label: "C:"},
			manifest.Entry{ID: 2, Parent: 1, Kind: manifest.Dir, Name: names[0]},
			manifest.Entry{ID: 3, Parent: 2, Kind: manifest.Dir, Name: names[1]},
			manifest.Entry{ID: 4, Parent: 3, Kind: manifest.File, Name: "a.dll"})
		h := newHome(t, f, "anna")
		d, err := h.run(1)
		if err != nil || d.AsideCount != 1 || d.Files != 1 {
			t.Errorf("%q: %v %+v", names, err, d)
		}
		filepath.WalkDir(h.c, func(p string, _ os.DirEntry, _ error) error {
			if filepath.Base(p) == "a.dll" {
				t.Errorf("%q: geschrieben nach %s", names, p)
			}
			return nil
		})
	}
}
