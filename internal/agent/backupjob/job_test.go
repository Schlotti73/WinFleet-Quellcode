package backupjob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// fakeServer kennt wie der echte nur die eigenen Chunks des PCs (I12).
type fakeServer struct {
	own      map[backup.Hash][]byte
	last     string // SHA-256 des letzten Manifests
	entries  []manifest.Entry
	packs    int
	have     int
	failPack error
	report   protocol.BackupReport
}

func newFake() *fakeServer { return &fakeServer{own: map[backup.Hash][]byte{}} }

func (f *fakeServer) BackupHave(_ context.Context, _ string, hashes []string) ([]int, error) {
	f.have++
	if len(hashes) > protocol.MaxBackupHave {
		return nil, errors.New("zu viele Hashes")
	}
	var miss []int
	for i, s := range hashes {
		h, err := backup.ParseHash(s)
		if err != nil {
			return nil, err
		}
		if _, ok := f.own[h]; !ok {
			miss = append(miss, i)
		}
	}
	return miss, nil
}

func (f *fakeServer) BackupPack(_ context.Context, _ string, body []byte) (protocol.BackupPackResponse, error) {
	if f.failPack != nil {
		return protocol.BackupPackResponse{}, f.failPack
	}
	f.packs++
	r := protocol.NewBackupPackReader(bytes.NewReader(body))
	var resp protocol.BackupPackResponse
	for {
		c, err := r.Next()
		if errors.Is(err, io.EOF) {
			return resp, nil
		}
		if err != nil {
			return resp, err
		}
		resp.Chunks++
		resp.Uploaded += int64(len(c.Data))
		if _, ok := f.own[c.Hash]; !ok {
			resp.Stored++
		}
		f.own[c.Hash] = slices.Clone(c.Data)
	}
}

func (f *fakeServer) BackupCommit(_ context.Context, _ string, req protocol.BackupCommitRequest) (protocol.BackupCommitResponse, error) {
	hashes := req.Manifest
	if req.Report == nil {
		return protocol.BackupCommitResponse{}, errors.New("Bericht fehlt")
	}
	if err := req.Report.Validate(); err != nil {
		return protocol.BackupCommitResponse{}, err
	}
	f.report = *req.Report
	var raw bytes.Buffer
	for _, s := range hashes {
		h, _ := backup.ParseHash(s)
		d, ok := f.own[h]
		if !ok {
			return protocol.BackupCommitResponse{}, errors.New("Manifest-Chunk fehlt")
		}
		raw.Write(d)
	}
	mr, err := manifest.NewReader(bytes.NewReader(raw.Bytes()))
	if err != nil {
		return protocol.BackupCommitResponse{}, err
	}
	var ents []manifest.Entry
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return protocol.BackupCommitResponse{}, err
		}
		for _, h := range e.Chunks {
			if _, ok := f.own[h]; !ok {
				return protocol.BackupCommitResponse{}, errors.New("fremder Chunk im Manifest")
			}
		}
		ents = append(ents, e)
	}
	sum := sha256.Sum256(raw.Bytes())
	f.last, f.entries = hex.EncodeToString(sum[:]), ents
	return protocol.BackupCommitResponse{Snapshot: mr.Header().Snapshot.String(), ManifestSHA256: f.last, Files: int64(len(ents))}, nil
}

// content setzt eine Datei aus den gespeicherten Chunks zusammen.
func (f *fakeServer) content(t *testing.T, e manifest.Entry) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, h := range e.Chunks {
		d, ok := f.own[h]
		if !ok {
			t.Fatalf("Chunk von %s fehlt", e.Name)
		}
		b.Write(d)
	}
	return b.Bytes()
}

// paths liefert die Pfade aller Einträge des letzten Stands.
func (f *fakeServer) paths() map[string]manifest.Entry {
	names := map[uint64]string{}
	out := map[string]manifest.Entry{}
	for _, e := range f.entries {
		p := e.Name
		if e.Kind == manifest.Volume {
			p = ""
		} else if pp := names[e.Parent]; pp != "" {
			p = pp + `\` + e.Name
		}
		names[e.ID] = p
		if e.Kind != manifest.Volume {
			out[p] = e
		}
	}
	return out
}

func randomData(n int, seed uint64) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewPCG(seed, seed^7))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

const testGUID = "11111111-2222-3333-4444-555555555555"

type testEnv struct {
	t     *testing.T
	root  string
	state string
	srv   *fakeServer
	pc    backup.ID
	pol   protocol.BackupPolicy
	ms    []MSItem
	now   time.Time
	prog  *Progress
}

func newTestEnv(t *testing.T) *testEnv {
	base := t.TempDir()
	root := filepath.Join(base, "vol")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	pc, _ := backup.NewID()
	pol := protocol.DefaultBackupPolicy()
	return &testEnv{t: t, root: root, state: filepath.Join(base, "state"), srv: newFake(), pc: pc, pol: pol,
		now: time.Date(2026, 12, 22, 22, 0, 0, 0, time.UTC)}
}

func (e *testEnv) setPolicy(f func(*protocol.BackupPolicy)) {
	f(&e.pol)
	e.pol.Version = e.pol.Hash()
	if err := e.pol.Validate(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) run(last string) (Result, error) {
	e.t.Helper()
	root := e.root
	if runtime.GOOS == "windows" {
		root = `\\?\` + root
	}
	j := &Job{
		Server:   e.srv,
		Run:      protocol.BackupBeginResponse{RunID: "lauf", LastManifest: last},
		PC:       e.pc,
		Policy:   e.pol,
		Volumes:  []Volume{{GUID: testGUID, Label: "T:", Drive: 'T', Root: root}},
		FS:       WinFS{},
		Match:    MatchConfig{SystemDrive: 'T', Profiles: []Profile{{Drive: 'T', Dir: []string{"Users", "anna"}}}},
		MSItems:  e.ms,
		Getenv:   func(string) string { return "" },
		State:    e.state,
		Created:  e.now,
		Now:      func() time.Time { return e.now },
		Progress: e.prog,
	}
	return j.Execute(context.Background())
}

func (e *testEnv) mustRun(last string) Result {
	e.t.Helper()
	r, err := e.run(last)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func excluded(r Report, label string) Count {
	for _, x := range r.Excluded {
		if x.Label == label {
			return x.BackupCount
		}
	}
	return Count{Files: -1}
}

func TestJobRunAndReuse(t *testing.T) {
	e := newTestEnv(t)
	big := randomData(3<<20, 1)
	write(t, e.root, `Users\anna\Dokumente\gross.bin`, big)
	write(t, e.root, `Users\anna\Dokumente\klein.txt`, []byte("hallo"))
	write(t, e.root, `Users\anna\Dokumente\leer.txt`, nil)
	write(t, e.root, `Users\anna\AppData\Local\Temp\weg.tmp`, []byte("temp"))
	write(t, e.root, `Users\anna\Downloads\film.iso`, []byte("iso"))
	write(t, e.root, `Users\anna\Downloads\bleibt.pdf`, []byte("pdf"))
	write(t, e.root, `Spiele\spiel.exe`, []byte("spiel"))
	write(t, e.root, `$Recycle.Bin\x`, []byte("papierkorb"))
	write(t, e.root, `pagefile.sys`, []byte("pf"))
	write(t, e.root, `Windows\notepad.exe`, []byte("np"))
	write(t, e.root, `Daten\Unterordner\a.txt`, []byte("a"))
	if err := os.Link(filepath.Join(e.root, `Users\anna\Dokumente\klein.txt`), filepath.Join(e.root, `Users\anna\zweiter-name.txt`)); err != nil {
		t.Fatal(err)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) { p.Rules = []string{`*.iso`, `\Spiele`, `{Profil}\Musik`} })

	r1 := e.mustRun("")
	rep := r1.Report
	if !rep.FullRead || rep.Reused.Files != 0 || rep.Read.Files != 5 || rep.Hardlinks != 1 {
		t.Errorf("erster Lauf: %+v", rep)
	}
	got := e.srv.paths()
	for _, p := range []string{`Users\anna\Dokumente\gross.bin`, `Users\anna\Dokumente\leer.txt`, `Users\anna\Downloads\bleibt.pdf`, `Daten\Unterordner\a.txt`} {
		if _, ok := got[p]; !ok {
			t.Errorf("%s fehlt im Manifest", p)
		}
	}
	for _, p := range []string{`Users\anna\AppData\Local\Temp`, `Users\anna\Downloads\film.iso`, `Spiele`, `$Recycle.Bin`, `pagefile.sys`, `Windows`} {
		if _, ok := got[p]; ok {
			t.Errorf("%s ist im Manifest", p)
		}
	}
	if !bytes.Equal(e.srv.content(t, got[`Users\anna\Dokumente\gross.bin`]), big) {
		t.Error("Inhalt von gross.bin falsch")
	}
	if hl := got[`Users\anna\zweiter-name.txt`]; hl.Kind != manifest.Hardlink || hl.Link != got[`Users\anna\Dokumente\klein.txt`].ID {
		t.Errorf("Hardlink: %+v", hl)
	}
	if c := excluded(rep, "*.iso"); c.Files != 1 {
		t.Errorf("*.iso: %+v", c)
	}
	if c := excluded(rep, `{Profil}\Musik`); c.Files != 0 {
		t.Errorf("Regel ohne Treffer fehlt: %+v", c)
	}
	if c := excluded(rep, `\Spiele`); c.Files != 1 || c.Bytes != 5 {
		t.Errorf(`\Spiele: %+v`, c)
	}
	// Im Bericht, aber ohne Zahlen: Der Inhalt wird nicht gezählt.
	if c := excluded(rep, `T:\Windows`); c != (Count{}) {
		t.Errorf("Windows (S5): %+v", c)
	}
	if c := excluded(rep, `T:\Users\*\AppData\Local\Temp`); c.Files != 1 {
		t.Errorf("Temp: %+v", c)
	}
	if rep.Top[0].Path != `T:\Users\anna\Dokumente\gross.bin` {
		t.Errorf("Zuwachs: %+v", rep.Top)
	}
	firstUpload := rep.Uploaded

	// Zweiter Lauf mit lokaler Kopie: nichts neu gelesen, nur das
	// Manifest kann sich ändern.
	e.now = e.now.Add(24 * time.Hour)
	r2 := e.mustRun(r1.ManifestSHA256)
	if r2.Report.FullRead || r2.Report.Read.Files != 0 || r2.Report.Reused.Files != 5 {
		t.Errorf("zweiter Lauf: %+v", r2.Report)
	}
	if r2.Report.Uploaded >= firstUpload/10 {
		t.Errorf("zweiter Lauf lädt %d von %d Byte", r2.Report.Uploaded, firstUpload)
	}

	// Geänderte Datei wird gelesen, die übrigen übernommen.
	big2 := slices.Clone(big)
	copy(big2[1<<20:], "geändert")
	write(t, e.root, `Users\anna\Dokumente\gross.bin`, big2)
	os.Chtimes(filepath.Join(e.root, `Users\anna\Dokumente\gross.bin`), e.now, e.now)
	r3 := e.mustRun(r2.ManifestSHA256)
	if r3.Report.Read.Files != 1 || r3.Report.Reused.Files != 4 || r3.Report.Uploaded > 3<<20 {
		t.Errorf("dritter Lauf: %+v", r3.Report)
	}
	if !bytes.Equal(e.srv.content(t, e.srv.paths()[`Users\anna\Dokumente\gross.bin`]), big2) {
		t.Error("geänderter Inhalt falsch")
	}

	// Fehlt dem Server ein übernommener Chunk (Prüfung mit Befund), liest
	// der Lauf die Datei neu.
	for _, h := range e.srv.paths()[`Daten\Unterordner\a.txt`].Chunks {
		delete(e.srv.own, h)
	}
	r4 := e.mustRun(r3.ManifestSHA256)
	if r4.Report.Reread != 1 || r4.Report.Read.Files != 1 {
		t.Errorf("Neulesen: %+v", r4.Report)
	}
	e.srv.content(t, e.srv.paths()[`Daten\Unterordner\a.txt`])

	// Passt die lokale Kopie nicht, wird alles gelesen, aber kaum etwas
	// hochgeladen (I22).
	r5 := e.mustRun("ffff")
	if !r5.Report.FullRead || r5.Report.Read.Files != 5 || r5.Report.UploadedChunks > int64(r5.Report.ManifestChunks) {
		t.Errorf("ohne Kopie: %+v", r5.Report)
	}

	// Nach FullReadDays liest der Lauf wieder alles.
	e.now = e.now.Add(31 * 24 * time.Hour)
	r6 := e.mustRun(r5.ManifestSHA256)
	if !r6.Report.FullRead || r6.Report.Reused.Files != 0 {
		t.Errorf("volles Lesen: %+v", r6.Report)
	}
	r7 := e.mustRun(r6.ManifestSHA256)
	if r7.Report.FullRead {
		t.Error("volles Lesen zweimal hintereinander")
	}
}

// Ein Fehler beim Upload lässt die lokale Kopie unverändert.
func TestJobFailKeepsState(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `a.txt`, []byte("eins"))
	r1 := e.mustRun("")
	write(t, e.root, `b.txt`, []byte("zwei"))
	e.srv.failPack = errors.New("Server antwortet 409 run_limit")
	if _, err := e.run(r1.ManifestSHA256); err == nil || !strings.Contains(err.Error(), "run_limit") {
		t.Fatalf("Fehler erwartet: %v", err)
	}
	m, err := loadMeta(e.state)
	if err != nil || m.SHA256 != r1.ManifestSHA256 {
		t.Errorf("lokale Kopie geändert: %+v %v", m, err)
	}
	e.srv.failPack = nil
	r2 := e.mustRun(r1.ManifestSHA256)
	if r2.Report.Reused.Files != 1 || r2.Report.Read.Files != 1 {
		t.Errorf("nach dem Fehler: %+v", r2.Report)
	}
}

// Markierungsdateien (I13): ohne Bestätigung gesichert, bestätigt
// ausgenommen, geändert wieder gesichert.
func TestJobMarkers(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `Spiele\.winfleet-nobackup`, []byte("Spiele, lassen sich neu laden"))
	write(t, e.root, `Spiele\riesig.pak`, []byte("pak"))
	write(t, e.root, `Groß\.winfleet-nobackup`, bytes.Repeat([]byte("x"), MaxMarkerSize+1))
	write(t, e.root, `Groß\daten`, []byte("d"))
	r1 := e.mustRun("")
	if _, ok := e.srv.paths()[`Spiele\riesig.pak`]; !ok {
		t.Error("ohne Bestätigung nicht gesichert")
	}
	var pending MarkerReport
	for _, m := range r1.Report.Markers {
		switch m.Path {
		case `\Spiele`:
			pending = m
		case `\Groß`:
			if m.State != MarkerInvalid {
				t.Errorf("zu große Markierung: %+v", m)
			}
		}
	}
	if pending.State != MarkerPending || pending.Content != "Spiele, lassen sich neu laden" || pending.Files != 2 {
		t.Fatalf("wartende Markierung: %+v", pending)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Markers = []protocol.Marker{{Volume: testGUID, Path: `\spiele`, SHA256: pending.SHA256},
			{Volume: testGUID, Path: `\Weg`, SHA256: pending.SHA256}}
	})
	r2 := e.mustRun(r1.ManifestSHA256)
	if _, ok := e.srv.paths()[`Spiele`]; ok {
		t.Error("bestätigter Ordner gesichert")
	}
	states := map[string]string{}
	for _, m := range r2.Report.Markers {
		states[m.Path] = m.State
	}
	if states[`\Spiele`] != MarkerConfirmed || states[`\Weg`] != MarkerMissing {
		t.Errorf("Markierungen: %+v", r2.Report.Markers)
	}
	write(t, e.root, `Spiele\.winfleet-nobackup`, []byte("geändert"))
	e.mustRun(r2.ManifestSHA256)
	if _, ok := e.srv.paths()[`Spiele\riesig.pak`]; !ok {
		t.Error("geänderte Markierung nimmt weiter aus")
	}
}

// Volume des Repositorys nur mit GUID in der Policy ganz ausgenommen.
func TestJobRepoVolume(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, RepoConfig, []byte("{}"))
	write(t, e.root, `packs\x`, []byte("pack"))
	r := e.mustRun("")
	if len(r.Report.RepoFiles) != 1 || r.Report.Volumes != 1 {
		t.Errorf("fremde Kennungsdatei: %+v", r.Report)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) { p.RepoVolumes = []string{testGUID} })
	r = e.mustRun(r.ManifestSHA256)
	if r.Report.Volumes != 0 || len(r.Report.RepoVolumes) != 1 || len(e.srv.entries) != 0 {
		t.Errorf("Repository-Volume: %+v", r.Report)
	}
}

// Eine Regel für ein ganzes Laufwerk nimmt alles darauf aus, auch lose
// Dateien; Regeln für andere Laufwerke nichts.
func TestJobWholeDrive(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `Backup\a\x.omg`, []byte("abc"))
	write(t, e.root, `lose.txt`, []byte("de"))
	e.setPolicy(func(p *protocol.BackupPolicy) { p.Rules = []string{`F:\`} })
	e.prog = &Progress{}
	r := e.mustRun("")
	if r.Report.Volumes != 1 || r.Report.Saved.Files != 2 {
		t.Fatalf("anderes Laufwerk: %+v", r.Report)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) { p.Rules = []string{`t:\`} })
	e.prog = &Progress{}
	r = e.mustRun("") // ohne Stand: zählt vorher
	if r.Report.Volumes != 0 || r.Report.Saved.Files != 0 || len(e.srv.entries) != 0 {
		t.Errorf("ganzes Laufwerk gesichert: %+v, %d Einträge", r.Report, len(e.srv.entries))
	}
	if got := excluded(r.Report, `t:\`); got != (Count{Files: 2, Bytes: 5}) {
		t.Errorf("Ausschluss im Bericht: %+v", got)
	}
	if p := e.prog.Get(); p.Total.Files != 0 {
		t.Errorf("vorher gezählt: %+v", p.Total)
	}
}

func TestJobJunctionAndMicrosoft(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("nur Windows")
	}
	e := newTestEnv(t)
	write(t, e.root, `Ziel\x.txt`, []byte("x"))
	write(t, e.root, `Outlook\post.ost`, []byte("ost"))
	write(t, e.root, `Outlook\archiv.pst`, []byte("pst"))
	write(t, e.root, `Dumps\a\b.dmp`, []byte("dmp"))
	out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(e.root, "Verweis"), filepath.Join(e.root, "Ziel")).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	e.ms = []MSItem{
		{List: ListNotToBackup, Value: "Outlook", Text: `\Outlook\*.ost`},
		{List: ListNotToSnapshot, Value: "Dumps", Text: `$AllVolumes$\Dumps\* /s`},
		{List: ListNotToBackup, Value: "Kaputt", Text: `%UNBEKANNT%\x`},
	}
	r := e.mustRun("")
	got := e.srv.paths()
	if j := got[`Verweis`]; j.Kind != manifest.Junction || !strings.HasSuffix(j.Target, `\Ziel`) {
		t.Errorf("Junction: %+v", j)
	}
	if _, ok := got[`Verweis\x.txt`]; ok {
		t.Error("Junction verfolgt")
	}
	if _, ok := got[`Outlook\post.ost`]; ok {
		t.Error(".ost gesichert")
	}
	if _, ok := got[`Outlook\archiv.pst`]; !ok {
		t.Error(".pst fehlt")
	}
	if _, ok := got[`Dumps`]; ok {
		t.Error("Dumps gesichert")
	}
	if c := excluded(r.Report, `FilesNotToSnapshot\Dumps: $AllVolumes$\Dumps\* /s`); c.Files != 1 {
		t.Errorf("Dumps: %+v %+v", c, r.Report.Excluded)
	}
	if len(r.Report.MicrosoftBad) != 1 {
		t.Errorf("nicht deutbar: %v", r.Report.MicrosoftBad)
	}
	// Ein neuer Eintrag fällt beim nächsten Lauf auf.
	e.ms = append(e.ms, MSItem{List: ListNotToBackup, Value: "Neu", Text: `\Daten\*.tmp /s`})
	r = e.mustRun(r.ManifestSHA256)
	for _, x := range r.Report.Excluded {
		if x.New != (x.Label == `FilesNotToBackup\Neu: \Daten\*.tmp /s`) {
			t.Errorf("neu: %+v", x)
		}
	}
}

// Eine laufende VM hält ihre VHDX offen; Windows trägt die Änderungszeit dann
// oft erst später ein. Der Lauf liest solche Dateien deshalb immer.
func TestAlwaysReadVirtualDisks(t *testing.T) {
	e := newTestEnv(t)
	when := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	put := func(name string, b byte) {
		write(t, e.root, name, bytes.Repeat([]byte{b}, 1000))
		if err := os.Chtimes(filepath.Join(e.root, name), when, when); err != nil {
			t.Fatal(err)
		}
	}
	put(`VMs\a.VHDX`, 1)
	put(`VMs\b.bin`, 1)
	r := e.mustRun("")
	put(`VMs\a.VHDX`, 2)
	r = e.mustRun(r.ManifestSHA256)
	if got := e.srv.content(t, e.srv.paths()[`VMs\a.VHDX`]); got[0] != 2 {
		t.Fatal("alter Inhalt der VHDX übernommen")
	}
	if r.Report.Reused.Files != 1 || r.Report.ChangedSameTime != 0 {
		t.Fatalf("%+v", r.Report)
	}
}
