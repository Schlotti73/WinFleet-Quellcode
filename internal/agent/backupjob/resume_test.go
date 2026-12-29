package backupjob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// readLog sammelt die Namen der geöffneten Dateien.
type readLog struct {
	watchFS
	names chan string
}

func newReadLog() *readLog {
	l := &readLog{names: make(chan string, 10_000)}
	l.onOpen = func(p string) { l.names <- p }
	return l
}

func (l *readLog) list(root string) []string {
	close(l.names)
	var out []string
	for p := range l.names {
		out = append(out, strings.TrimPrefix(p, `\\?\`+root+`\`))
	}
	slices.Sort(out)
	return out
}

// interrupt sichert, bis der Server n Packs hat, und hält dann an.
func (e *testEnv) interrupt(last string, n int) Report {
	e.t.Helper()
	stop := false
	srv := &packHook{fakeServer: e.srv}
	srv.f = func(context.Context, int) error { return nil }
	j := e.job(srv, &watchFS{})
	j.Run.LastManifest = last
	j.Now = func() time.Time { return e.now }
	j.Stop = func() string {
		if e.srv.packs >= n {
			stop = true
		}
		if stop {
			return "battery"
		}
		return ""
	}
	// Mit Bandbreitengrenze wartet der Lauf auf jeden Pack; so ist sicher,
	// wo er anhält, und e.srv.packs wird nicht gleichzeitig geändert.
	j.Policy.BandwidthKBps = protocol.MaxBandwidthKBps
	r, err := j.Execute(context.Background())
	var se *StopError
	if !errors.As(err, &se) {
		e.t.Fatalf("nicht angehalten: %v", err)
	}
	return r.Report
}

// resume sichert zu Ende und liefert die dabei gelesenen Dateien.
func (e *testEnv) resume(last string) (Result, []string) {
	e.t.Helper()
	l := newReadLog()
	j := e.job(e.srv, l)
	j.Run.LastManifest = last
	j.Now = func() time.Time { return e.now }
	r, err := j.Execute(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return r, l.list(e.root)
}

func (e *testEnv) leftovers() []string {
	ents, err := os.ReadDir(e.state)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

// Eine abgebrochene erste Sicherung liest beim nächsten Mal nur den Rest und
// was sich geändert hat.
func TestResumeFirstBackup(t *testing.T) {
	e := newTestEnv(t)
	files := e.tree()
	files[`d0\platte.vhdx`] = randomData(1000, 77)
	write(t, e.root, `d0\platte.vhdx`, files[`d0\platte.vhdx`])
	start := e.now
	r1 := e.interrupt("", 1)
	if r1.Saved.Files < 50 || r1.Saved.Files >= int64(len(files)) {
		t.Fatalf("Abbruch an ungeeigneter Stelle: %+v", r1.Saved)
	}

	// Geändert, gelöscht, neu und beim Server verloren.
	e.now = e.now.Add(12 * time.Hour)
	files[`d0\f003`] = []byte("geändert")
	files[`d0\f003a`] = []byte("neu")
	for _, p := range []string{`d0\f003`, `d0\f003a`} {
		write(t, e.root, p, files[p])
	}
	delete(files, `d0\f004`)
	if err := os.Remove(filepath.Join(e.root, `d0\f004`)); err != nil {
		t.Fatal(err)
	}
	for h, d := range e.srv.own {
		if bytes.Equal(d, files[`d0\f005`]) {
			delete(e.srv.own, h)
		}
	}
	r2, read := e.resume("")
	e.check(files)
	if _, ok := e.srv.paths()[`d0\f004`]; ok {
		t.Error("gelöschte Datei im Stand")
	}
	for _, p := range []string{`d0\f003`, `d0\f003a`, `d0\f005`, `d0\platte.vhdx`} {
		if !slices.Contains(read, p) {
			t.Errorf("%s nicht gelesen", p)
		}
	}
	for _, p := range []string{`d0\f001`, `d0\f020-gross`} {
		if slices.Contains(read, p) {
			t.Errorf("%s noch einmal gelesen", p)
		}
	}
	// f004 fehlt, f003, f005 und die VHDX werden neu gelesen.
	if want := r1.Saved.Files - 4; r2.Report.Reused.Files < want-1 || r2.Report.Reused.Files > want+1 {
		t.Errorf("%d übernommen, erwartet etwa %d", r2.Report.Reused.Files, want)
	}
	if !r2.Report.FullRead {
		t.Error("erste Sicherung gilt nicht als vollständig gelesen")
	}
	// Alles gelesen seit dem Beginn des ersten Laufs, nicht erst jetzt.
	if m, err := loadMeta(e.state); err != nil || !m.FullRead.Equal(start) {
		t.Errorf("vollständig gelesen am %v, erwartet %v (%v)", m.FullRead, start, err)
	}
	if l := e.leftovers(); !slices.Equal(l, []string{lastMeta, lastManifest}) {
		t.Errorf("Reste nach dem Abschluss: %v", l)
	}
}

// Auch die letzte fertige Datei vor dem Abbruch liest der nächste Lauf nicht
// noch einmal; bei einer sehr großen kostete das Stunden. So lag es in der
// VM-Probe vom 2026-12-25.
func TestResumeKeepsLastFile(t *testing.T) {
	e := newTestEnv(t)
	files := map[string][]byte{
		`$A.MARKER`:             {},
		`$B\Backup\ReAgent.xml`: randomData(1109, 1),
		`$B\Backup\Winre.wim`:   randomData(60<<20, 2),
		`$B\Backup\danach.txt`:  randomData(500, 3),
	}
	for p, d := range files {
		write(t, e.root, p, d)
	}
	r1 := e.interrupt("", 2)
	if r1.Saved.Files != 2 {
		t.Fatalf("Abbruch an ungeeigneter Stelle: %+v", r1.Saved)
	}
	r2, read := e.resume("")
	e.check(files)
	if r2.Report.Reused != r1.Saved || slices.Contains(read, `$B\Backup\ReAgent.xml`) {
		t.Errorf("übernommen %+v von %+v, gelesen %v", r2.Report.Reused, r1.Saved, read)
	}
}

// Nach einem Stromausfall fehlt das Ende des Manifests oder besteht aus
// Nullen. Alles davor zählt.
func TestResumeAfterPowerLoss(t *testing.T) {
	for name, damage := range map[string]func([]byte) []byte{
		"abgeschnitten": func(b []byte) []byte { return b[:len(b)*2/3] },
		"Nullen":        func(b []byte) []byte { clear(b[len(b)*2/3:]); return b },
		"leer":          func([]byte) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			files := e.tree()
			r1 := e.interrupt("", 1)
			p := filepath.Join(e.state, tmpManifest)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, damage(b), 0o600); err != nil {
				t.Fatal(err)
			}
			r2, _ := e.resume("")
			e.check(files)
			if n := r2.Report.Reused.Files; n >= r1.Saved.Files || (n == 0) != (name == "leer") {
				t.Errorf("%d von %d übernommen", n, r1.Saved.Files)
			}
		})
	}
}

// Bricht der zweite Lauf früher ab als der erste, bleibt dessen Fortschritt.
// Bricht er später ab, zählt seiner, samt dem Teil aus dem ersten.
func TestResumeTwice(t *testing.T) {
	e := newTestEnv(t)
	files := e.tree()
	for i, p := range []string{`e1\gross`, `e2\gross`, `e3\gross`} {
		files[p] = randomData(15<<20, uint64(600+i))
		write(t, e.root, p, files[p])
	}
	first := e.interrupt("", 1).Saved.Files
	if n := e.interrupt("", 0).Saved.Files; n != 0 { // sofort
		t.Fatalf("%d Dateien im zweiten Lauf", n)
	}
	third := e.interrupt("", e.srv.packs+1)
	if third.Reused.Files < first-1 || third.Saved.Files <= first {
		t.Fatalf("dritter Lauf: %+v, erster kam bis %d", third, first)
	}
	r, _ := e.resume("")
	e.check(files)
	if r.Report.Reused.Files < third.Saved.Files-1 {
		t.Errorf("%d übernommen, der dritte Lauf kam bis %d", r.Report.Reused.Files, third.Saved.Files)
	}
}

// Mit einem Stand ergänzen sich dessen lokale Kopie und die Reste des
// abgebrochenen Laufs.
func TestResumeWithSnapshot(t *testing.T) {
	setup := func(t *testing.T) (*testEnv, map[string][]byte, Result) {
		e := newTestEnv(t)
		files := e.tree()
		r1 := e.mustRun("")
		e.now = e.now.Add(24 * time.Hour)
		for i, p := range []string{`d0\f000-neu`, `d1\f060-neu`, `d5\z-neu`} {
			files[p] = randomData(12<<20, uint64(500+i))
			write(t, e.root, p, files[p])
		}
		e.interrupt(r1.ManifestSHA256, e.srv.packs+1)
		return e, files, r1
	}
	t.Run("ergänzt", func(t *testing.T) {
		e, files, r1 := setup(t)
		r2, read := e.resume(r1.ManifestSHA256)
		e.check(files)
		if slices.Contains(read, `d0\f000-neu`) || !slices.Contains(read, `d5\z-neu`) || len(read) > 2 || r2.Report.FullRead {
			t.Errorf("gelesen: %v, alles gelesen: %v", read, r2.Report.FullRead)
		}
	})
	t.Run("alles neu lesen", func(t *testing.T) {
		e, files, r1 := setup(t)
		e.now = e.now.Add(60 * 24 * time.Hour)
		r2, read := e.resume(r1.ManifestSHA256)
		e.check(files)
		if len(read) != len(files) || !r2.Report.FullRead {
			t.Errorf("%d von %d gelesen", len(read), len(files))
		}
	})
	t.Run("anderer Stand", func(t *testing.T) {
		e, files, _ := setup(t)
		_, read := e.resume("ffff")
		e.check(files)
		if len(read) != len(files) {
			t.Errorf("%d von %d gelesen", len(read), len(files))
		}
	})
}
