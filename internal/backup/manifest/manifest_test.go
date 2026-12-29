package manifest

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

func header() Header {
	return Header{
		Format:   Format,
		Snapshot: backup.ID{1, 2, 3},
		PC:       backup.ID{9, 9},
		Created:  time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC),
	}
}

func hashes(n int, seed byte) []backup.Hash {
	out := make([]backup.Hash, n)
	for i := range out {
		out[i] = backup.Sum([]byte{seed, byte(i), byte(i >> 8), byte(i >> 16)})
	}
	return out
}

// sample: ein Volume mit Ordnern, Dateien, Verknüpfung, Hardlink und einer
// großen Datei mit Fortsetzungszeilen.
func sample() []Entry {
	return []Entry{
		{ID: 1, Kind: Volume, Name: "Volume{1b2c}", Label: "C:"},
		{ID: 2, Parent: 1, Kind: Dir, Name: "Users"},
		{ID: 3, Parent: 2, Kind: Dir, Name: "anna"},
		{ID: 4, Parent: 3, Kind: Dir, Name: "Dokumente"},
		{ID: 5, Parent: 4, Kind: File, Name: "Brief.docx", Size: 300 << 10, ModTime: 1, Attr: 32, FileID: "00ab", Chunks: hashes(2, 1)},
		{ID: 6, Parent: 4, Kind: Dir, Name: "Privat"},
		{ID: 7, Parent: 6, Kind: File, Name: "Tagebuch.txt", Size: 10, Chunks: hashes(1, 2)},
		{ID: 8, Parent: 3, Kind: Hardlink, Name: "Tagebuch-Link.txt", Link: 7},
		{ID: 9, Parent: 3, Kind: Symlink, Name: "Ablage", Target: `D:\Ablage`},
		{ID: 10, Parent: 3, Kind: File, Name: "leer.txt"},
		{ID: 12, Parent: 1, Kind: File, Name: "gross.vhdx", Size: 5000 * 512 << 10, Chunks: hashes(5000, 3)},
	}
}

func write(t *testing.T, h Header, es []Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, h)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readAll(b []byte) (Header, []Entry, error) {
	r, err := NewReader(bytes.NewReader(b))
	if err != nil {
		return Header{}, nil, err
	}
	var out []Entry
	for {
		e, err := r.Next()
		if errors.Is(err, io.EOF) {
			return r.Header(), out, nil
		}
		if err != nil {
			return r.Header(), out, err
		}
		out = append(out, e)
	}
}

func equalEntries(t *testing.T, got, want []Entry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d Einträge, erwartet %d", len(got), len(want))
	}
	for i := range want {
		g, w := got[i], want[i]
		gc, wc := g.Chunks, w.Chunks
		g.Chunks, w.Chunks = nil, nil
		if g.ID != w.ID || !isEmptyDiff(g, w) || len(gc) != len(wc) {
			t.Fatalf("Eintrag %d: %+v, erwartet %+v", i, got[i].ID, want[i].ID)
		}
		for j := range wc {
			if gc[j] != wc[j] {
				t.Fatalf("Eintrag %d, Chunk %d verschieden", w.ID, j)
			}
		}
	}
}

func isEmptyDiff(a, b Entry) bool {
	return a.Parent == b.Parent && a.Kind == b.Kind && a.Name == b.Name && a.Label == b.Label &&
		a.Size == b.Size && a.ModTime == b.ModTime && a.Attr == b.Attr && a.FileID == b.FileID &&
		a.Target == b.Target && a.Link == b.Link
}

func TestRoundTrip(t *testing.T) {
	b := write(t, header(), sample())
	if n := bytes.Count(b, []byte(`"more"`)); n != 1 {
		t.Fatalf("%d Fortsetzungszeilen, erwartet 1", n)
	}
	h, es, err := readAll(b)
	if err != nil {
		t.Fatal(err)
	}
	if h != header() {
		t.Fatalf("Kopf %+v", h)
	}
	equalEntries(t, es, sample())
	// Gleicher Inhalt ergibt gleiche Bytes: Voraussetzung für Deduplizierung.
	if !bytes.Equal(b, write(t, header(), sample())) {
		t.Fatal("zweimal geschrieben, verschiedene Bytes")
	}
}

func TestWriterRejects(t *testing.T) {
	bad := map[string]Entry{
		"ID nicht aufsteigend":   {ID: 1, Parent: 1, Kind: Dir, Name: "x"},
		"Elternteil fehlt":       {ID: 20, Parent: 19, Kind: Dir, Name: "x"},
		"Elternteil ist Datei":   {ID: 20, Parent: 5, Kind: Dir, Name: "x"},
		"Hardlink auf Ordner":    {ID: 20, Parent: 2, Kind: Hardlink, Name: "x", Link: 4},
		"Name mit Backslash":     {ID: 20, Parent: 2, Kind: Dir, Name: `a\b`},
		"Name ..":                {ID: 20, Parent: 2, Kind: Dir, Name: ".."},
		"Chunks passen nicht":    {ID: 20, Parent: 2, Kind: File, Name: "x", Size: 10, Chunks: hashes(2, 1)},
		"Datei ohne Chunks":      {ID: 20, Parent: 2, Kind: File, Name: "x", Size: 10},
		"Ordner mit Größe":       {ID: 20, Parent: 2, Kind: Dir, Name: "x", Size: 1},
		"Volume mit Elternteil":  {ID: 20, Parent: 1, Kind: Volume, Name: "x"},
		"unbekannte Art":         {ID: 20, Parent: 2, Kind: "device", Name: "x"},
		"Symlink ohne Ziel":      {ID: 20, Parent: 2, Kind: Symlink, Name: "x"},
		"Bezeichnung bei Ordner": {ID: 20, Parent: 2, Kind: Dir, Name: "x", Label: "C:"},
		"Datei-ID groß":          {ID: 20, Parent: 2, Kind: Dir, Name: "x", FileID: "00AB"},
	}
	for name, e := range bad {
		var buf bytes.Buffer
		w, _ := NewWriter(&buf, header())
		for _, s := range sample()[:6] {
			if err := w.Add(s); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Add(e); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	h := header()
	h.Snapshot = backup.ID{}
	if _, err := NewWriter(io.Discard, h); err == nil {
		t.Error("Kopf ohne Stand-ID angenommen")
	}
}

func TestReaderRejects(t *testing.T) {
	good := string(write(t, header(), sample()))
	lines := strings.SplitAfter(good, "\n")
	cases := map[string]string{
		"leer":                  "",
		"ohne Endzeile":         strings.Join(lines[:len(lines)-2], ""),
		"abgeschnittene Zeile":  good[:len(good)-3],
		"Daten nach dem Ende":   good + "x",
		"falsche Anzahl":        strings.Replace(good, `{"end":11}`, `{"end":10}`, 1),
		"unbekanntes Feld":      strings.Replace(good, `"kind":"dir","name":"Users"`, `"kind":"dir","name":"Users","owner":"x"`, 1),
		"unbekanntes Feld Kopf": strings.Replace(good, `"format":1,`, `"format":1,"x":1,`, 1),
		"Format 2":              strings.Replace(good, `"format":1,`, `"format":2,`, 1),
		"Reihenfolge":           lines[0] + lines[2] + lines[1] + strings.Join(lines[3:], ""),
		"Fortsetzung allein":    lines[0] + `{"id":3,"more":["` + strings.Repeat("0", 64) + `"]}` + "\n" + strings.Join(lines[1:], ""),
		"Hash groß":             strings.Replace(good, hashes(1, 2)[0].String(), strings.ToUpper(hashes(1, 2)[0].String()), 1),
		"Endzeile mit Feld":     strings.Replace(good, `{"end":11}`, `{"end":11,"id":3}`, 1),
		"zwei Werte":            strings.Replace(good, `{"end":11}`, `{"end":11}{}`, 1),
	}
	for name, in := range cases {
		if _, _, err := readAll([]byte(in)); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
}

// Fehlt das Ende, kommen alle Einträge an, die sicher vollständig sind, auch
// der letzte. Der Fehler bleibt.
func TestReaderTruncated(t *testing.T) {
	es := sample()
	lines := strings.SplitAfter(string(write(t, header(), es)), "\n")
	// Kopf, 10 Einträge, gross.vhdx mit einer Fortsetzung, Endzeile, Rest.
	if len(lines) != 1+10+2+1+1 {
		t.Fatalf("%d Zeilen", len(lines))
	}
	cut := func(n int) string { return strings.Join(lines[:n], "") }
	for name, c := range map[string]struct {
		in   string
		want int
	}{
		"nach einem Eintrag":            {cut(6), 5},
		"mitten im nächsten":            {cut(6) + lines[6][:20], 5},
		"nächster ohne Zeilenende":      {cut(6) + strings.TrimSuffix(lines[6], "\n"), 5},
		"Nullen danach":                 {cut(6) + strings.Repeat("\x00", 500), 5},
		"vor der Endzeile":              {cut(13), 11},
		"Fortsetzung fehlt":             {cut(12), 10},
		"Fortsetzung abgeschnitten":     {cut(12) + lines[12][:200], 10},
		"nur der Kopf":                  {cut(1), 0},
		"Eintrag gegen die Reihenfolge": {cut(3) + lines[2], 2},
	} {
		_, got, err := readAll([]byte(c.in))
		if !errors.Is(err, ErrFormat) {
			t.Errorf("%s: Fehler %v", name, err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d Einträge, erwartet %d", name, len(got), c.want)
			continue
		}
		equalEntries(t, got, es[:c.want])
	}
}

func remove(t *testing.T, es []Entry, path string) ([]Entry, Removed) {
	t.Helper()
	r, err := NewReader(bytes.NewReader(write(t, header(), es)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, r.Header())
	st, err := RemovePath(r, w, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, out, err := readAll(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return out, st
}

func ids(es []Entry) []uint64 {
	var out []uint64
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

// Pfad aus einem Manifest entfernen (Probe B1, I20).
func TestRemovePath(t *testing.T) {
	out, st := remove(t, sample(), `c:\users\ANNA\Dokumente\Privat`)
	// Weg: Privat (6), Tagebuch (7) und der Hardlink darauf (8).
	if got := ids(out); !equalIDs(got, []uint64{1, 2, 3, 4, 5, 9, 10, 12}) {
		t.Fatalf("übrig: %v", got)
	}
	if st != (Removed{Entries: 3, Files: 1, Bytes: 10}) {
		t.Fatalf("entfernt: %+v", st)
	}
	// Die übrigen Einträge bleiben unverändert, samt IDs.
	want := sample()
	equalEntries(t, out, []Entry{want[0], want[1], want[2], want[3], want[4], want[8], want[9], want[10]})

	// Über die Volume-GUID, eine einzelne Datei.
	out, st = remove(t, sample(), `Volume{1B2C}\gross.vhdx`)
	if len(out) != 10 || st.Files != 1 || st.Bytes != 5000*512<<10 {
		t.Fatalf("Datei: %d übrig, %+v", len(out), st)
	}
	// Ganzes Volume.
	if out, _ = remove(t, sample(), `C:\`); len(out) != 0 {
		t.Fatalf("Volume: %d übrig", len(out))
	}
	// Pfad nicht vorhanden: nichts entfernt.
	if out, st = remove(t, sample(), `C:\Users\bernd`); len(out) != len(sample()) || st.Entries != 0 {
		t.Fatalf("fremder Pfad: %d übrig, %+v", len(out), st)
	}
	// Ein Ordner gleichen Namens an anderer Stelle bleibt.
	if out, _ = remove(t, sample(), `C:\Privat`); len(out) != len(sample()) {
		t.Fatal("Name an falscher Stelle entfernt")
	}
	if _, err := SplitPath(`C:\a\..\b`); err == nil {
		t.Fatal("Pfad mit .. angenommen")
	}
}

func equalIDs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
