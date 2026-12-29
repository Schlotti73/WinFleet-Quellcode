//go:build windows

package backupjob

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Ein Name mit einzelnem Surrogate steht im Bericht statt im Manifest; eine
// nicht lesbare Datei fehlt samt ihrem Hardlink, der Lauf gelingt trotzdem.
func TestJobBadNameAndUnreadable(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `gut.txt`, []byte("gut"))
	name := append(utf16.Encode([]rune(filepath.Join(e.root, "kaputt"))), 0xD800, 'x', 0)
	h, err := windows.CreateFile(&name[0], windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(h)
	write(t, e.root, `a-gesperrt.bin`, []byte("gesperrt"))
	locked := filepath.Join(e.root, "a-gesperrt.bin")
	if err := os.Link(locked, filepath.Join(e.root, "b-link.bin")); err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(locked)
	lh, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(lh)

	r := e.mustRun("")
	got := e.srv.paths()
	if _, ok := got[`gut.txt`]; !ok || len(got) != 1 {
		t.Errorf("Manifest: %v", got)
	}
	reasons := map[string]string{}
	for _, s := range r.Report.Skipped {
		reasons[s.Path] = s.Reason
	}
	if reasons[`T:\kaputt\uD800x`] != SkipBadName || reasons[`T:\a-gesperrt.bin`] != SkipUnreadable || reasons[`T:\b-link.bin`] != SkipHardlink {
		t.Errorf("Bericht: %+v", r.Report.Skipped)
	}
}

func TestDecodeName(t *testing.T) {
	for _, c := range []struct {
		in   []uint16
		want string
		bad  bool
	}{
		{utf16.Encode([]rune("Grüße 😀")), "Grüße 😀", false},
		{[]uint16{'a', 0xDC00}, `a\uDC00`, true},
		{[]uint16{0xD83D, 0xDE00, 0xD800}, `😀\uD800`, true},
	} {
		got, bad := decodeName(c.in)
		if got != c.want || bad != c.bad {
			t.Errorf("%v: %q %v", c.in, got, bad)
		}
	}
}

// TestJobOfflineNotRead: Eine ausgelagerte Datei ohne sichtbaren
// Reparse-Point (so erscheint ein Cloud-Platzhalter Prozessen, die ihn
// nicht sehen wollen) zählt als Cloud-Datei und wird nicht gelesen.
func TestJobOfflineNotRead(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `lokal.txt`, []byte("lokal"))
	write(t, e.root, `wolke.jpg`, []byte("nur in der Cloud"))
	p, _ := windows.UTF16PtrFromString(filepath.Join(e.root, "wolke.jpg"))
	if err := windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_OFFLINE); err != nil {
		t.Fatal(err)
	}
	r := e.mustRun("")
	got := e.srv.paths()
	if _, ok := got[`wolke.jpg`]; ok {
		t.Error("ausgelagerte Datei gesichert")
	}
	if _, ok := got[`lokal.txt`]; !ok {
		t.Error("lokale Datei fehlt")
	}
	if r.Report.Cloud.Files != 1 || r.Report.SkippedTotal != 0 {
		t.Errorf("Cloud %+v, übersprungen %d", r.Report.Cloud, r.Report.SkippedTotal)
	}
}

func TestExposePlaceholders(t *testing.T) {
	if err := ExposePlaceholders(); err != nil {
		t.Fatal(err)
	}
}
