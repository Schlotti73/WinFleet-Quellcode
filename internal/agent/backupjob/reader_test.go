package backupjob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// watchFS zählt offene Dateien und lässt einzelne scheitern oder warten.
type watchFS struct {
	WinFS
	open, max, opened atomic.Int64
	onOpen            func(path string)
	onRead            func(path string, n int64) error
}

func (w *watchFS) Open(path string) (io.ReadCloser, error) {
	if w.onOpen != nil {
		w.onOpen(path)
	}
	f, err := w.WinFS.Open(path)
	if err != nil {
		return nil, err
	}
	w.opened.Add(1)
	n := w.open.Add(1)
	for m := w.max.Load(); n > m && !w.max.CompareAndSwap(m, n); m = w.max.Load() {
	}
	return &watchFile{ReadCloser: f, fs: w, path: path}, nil
}

type watchFile struct {
	io.ReadCloser
	fs   *watchFS
	path string
	n    int64
}

func (f *watchFile) Read(b []byte) (int, error) {
	if f.fs.onRead != nil {
		if err := f.fs.onRead(f.path, f.n); err != nil {
			return 0, err
		}
	}
	n, err := f.ReadCloser.Read(b)
	f.n += int64(n)
	return n, err
}

func (f *watchFile) Close() error {
	f.fs.open.Add(-1)
	return f.ReadCloser.Close()
}

func (e *testEnv) job(srv Server, fs FS) *Job {
	return &Job{Server: srv, Run: protocol.BackupBeginResponse{RunID: "lauf"}, PC: e.pc, Policy: e.pol, FS: fs, State: e.state,
		Volumes: []Volume{{GUID: testGUID, Label: "T:", Drive: 'T', Root: `\\?\` + e.root}}, Match: MatchConfig{SystemDrive: 'T'},
		Created: e.now, Now: time.Now, Progress: &Progress{}}
}

// tree legt viele kleine Dateien und einige große an, durcheinander nach
// Namen, und liefert den Inhalt je Pfad.
func (e *testEnv) tree() map[string][]byte {
	files := map[string][]byte{}
	for i := range 300 {
		files[fmt.Sprintf(`d%d\f%03d`, i/50, i)] = randomData(i*37%5000, uint64(i))
	}
	for i := range 4 {
		files[fmt.Sprintf(`d%d\f%03d-gross`, i, i*50+20)] = randomData(7<<20+i, uint64(1000+i))
	}
	for p, d := range files {
		write(e.t, e.root, p, d)
	}
	return files
}

func (e *testEnv) check(files map[string][]byte) {
	e.t.Helper()
	got := e.srv.paths()
	for p, d := range files {
		if x, ok := got[p]; !ok || x.Size != int64(len(d)) || !bytes.Equal(e.srv.content(e.t, x), d) {
			e.t.Fatalf("%s fehlt oder hat falschen Inhalt", p)
		}
	}
}

// Mit einem und mit vielen Lesern entsteht dasselbe Manifest: Einträge,
// Reihenfolge und IDs hängen nicht davon ab, wer zuerst fertig ist.
func TestReadersKeepOrder(t *testing.T) {
	var want []manifest.Entry
	for _, n := range []int{1, 4, 16} {
		e := newTestEnv(t)
		files := e.tree()
		fs := &watchFS{}
		j := e.job(e.srv, fs)
		j.readers = n
		r, err := j.Execute(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		e.check(files)
		if fs.open.Load() != 0 || fs.max.Load() > int64(n) {
			t.Errorf("%d Leser: %d offen, höchstens %d zugleich", n, fs.open.Load(), fs.max.Load())
		}
		if p := j.Progress.Get(); p.Done != r.Report.Saved || p.Read != r.Report.Read.Bytes || r.Report.Read.Files != int64(len(files)) {
			t.Errorf("%d Leser: Fortschritt %+v, Bericht %+v", n, p, r.Report.Saved)
		}
		ents := slices.Clone(e.srv.entries)
		for i := range ents {
			ents[i].ModTime, ents[i].FileID = 0, ""
		}
		if want == nil {
			want = ents
		} else if fmt.Sprint(ents) != fmt.Sprint(want) {
			t.Errorf("%d Leser: anderes Manifest", n)
		}
	}
}

// Ein Lesefehler mitten in einer Datei nimmt nur sie aus dem Stand.
func TestReadersFileFails(t *testing.T) {
	e := newTestEnv(t)
	files := e.tree()
	const bad = `d1\f070-gross`
	delete(files, bad)
	fs := &watchFS{onRead: func(p string, n int64) error {
		if strings.HasSuffix(p, bad) && n > 4<<20 {
			return errors.New("defekter Sektor")
		}
		return nil
	}}
	r, err := e.job(e.srv, fs).Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.check(files)
	if _, ok := e.srv.paths()[bad]; ok || len(r.Report.Skipped) != 1 || r.Report.Skipped[0].Reason != SkipUnreadable {
		t.Errorf("defekte Datei: im Stand %v, Bericht %+v", ok, r.Report.Skipped)
	}
}

// packHook ruft f vor jedem Pack.
type packHook struct {
	*fakeServer
	f func(ctx context.Context, n int) error
	n int
}

func (h *packHook) BackupPack(ctx context.Context, run string, b []byte) (protocol.BackupPackResponse, error) {
	h.n++
	if err := h.f(ctx, h.n); err != nil {
		return protocol.BackupPackResponse{}, err
	}
	return h.fakeServer.BackupPack(ctx, run, b)
}

// Während ein Pack hochlädt, liest der Lauf weiter.
func TestReadDuringUpload(t *testing.T) {
	e := newTestEnv(t)
	files := e.tree()
	last := make(chan struct{})
	var once sync.Once
	fs := &watchFS{onOpen: func(p string) {
		if strings.HasSuffix(p, `d3\f170-gross`) { // erst nach über 16 MB
			once.Do(func() { close(last) })
		}
	}}
	srv := &packHook{fakeServer: e.srv, f: func(_ context.Context, n int) error {
		if n > 1 {
			return nil
		}
		select {
		case <-last:
			return nil
		case <-time.After(20 * time.Second):
			return errors.New("Lauf liest nicht weiter")
		}
	}}
	if _, err := e.job(srv, fs).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.check(files)
}

// Nach Execute ist keine Datei des Snapshots mehr offen und keine Anfrage
// mehr unterwegs, gleich wie der Lauf endet.
func TestNothingLeftOpen(t *testing.T) {
	limit := errors.New("run_limit")
	for _, c := range []struct {
		name string
		run  func(e *testEnv, j *Job, srv *packHook) (context.Context, func(error) bool)
	}{
		{"Fehler beim Upload", func(_ *testEnv, _ *Job, srv *packHook) (context.Context, func(error) bool) {
			srv.f = func(context.Context, int) error { return limit }
			return context.Background(), func(err error) bool { return errors.Is(err, limit) }
		}},
		{"Dienst endet", func(_ *testEnv, _ *Job, srv *packHook) (context.Context, func(error) bool) {
			ctx, cancel := context.WithCancel(context.Background())
			srv.f = func(ctx context.Context, _ int) error { cancel(); <-ctx.Done(); return ctx.Err() }
			return ctx, func(err error) bool { return errors.Is(err, context.Canceled) }
		}},
		{"angehalten", func(_ *testEnv, j *Job, srv *packHook) (context.Context, func(error) bool) {
			var stop atomic.Bool
			srv.f = func(context.Context, int) error { stop.Store(true); return nil }
			j.Stop = func() string {
				if stop.Load() {
					return "battery"
				}
				return ""
			}
			return context.Background(), func(err error) bool { var se *StopError; return errors.As(err, &se) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			files := e.tree()
			fs, srv := &watchFS{}, &packHook{fakeServer: e.srv}
			j := e.job(srv, fs)
			ctx, ok := c.run(e, j, srv)
			r, err := j.Execute(ctx)
			if !ok(err) {
				t.Fatalf("Fehler %v", err)
			}
			if fs.opened.Load() == 0 || fs.open.Load() != 0 {
				t.Errorf("%d Dateien geöffnet, %d noch offen", fs.opened.Load(), fs.open.Load())
			}
			var up int64
			for _, d := range e.srv.own {
				up += int64(len(d))
			}
			if r.Report.Uploaded != up {
				t.Errorf("Bericht nennt %d hochgeladene Bytes, der Server hat %d", r.Report.Uploaded, up)
			}
			// Der nächste Lauf wird fertig.
			if _, err := e.job(e.srv, fs).Execute(context.Background()); err != nil {
				t.Fatal(err)
			}
			e.check(files)
		})
	}
}

// Übernommene Chunks, die dem Server fehlen, während noch Dateien gelesen
// werden und ein Pack unterwegs ist: Alle betroffenen Dateien werden neu
// gelesen.
func TestRereadWhileReading(t *testing.T) {
	e := newTestEnv(t)
	files := e.tree()
	r1 := e.mustRun("")
	for i := range 4 {
		p := fmt.Sprintf(`neu%d\gross`, i)
		files[p] = randomData(9<<20, uint64(2000+i))
		write(t, e.root, p, files[p])
	}
	for _, p := range []string{`d0\f020-gross`, `d2\f120-gross`, `d5\f299`} {
		delete(e.srv.own, e.srv.paths()[p].Chunks[0])
	}
	r2 := e.mustRun(r1.ManifestSHA256)
	e.check(files)
	if r2.Report.Reread != 3 || r2.Report.Read.Files != 7 {
		t.Errorf("%d neu gelesen, %d gelesen", r2.Report.Reread, r2.Report.Read.Files)
	}
}
