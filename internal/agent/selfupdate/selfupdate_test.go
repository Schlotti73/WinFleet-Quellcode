package selfupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

type fakeDirs struct{}

func (fakeDirs) EnsureDir(p string) error { return os.MkdirAll(p, 0o700) }

type fetcher struct {
	manifests map[string]release.Envelope // "agent/0.8.1"
	files     map[string][]byte
}

func (f *fetcher) ReleaseManifest(_ context.Context, kind, version string) (release.Envelope, error) {
	e, ok := f.manifests[kind+"/"+version]
	if !ok {
		return e, &client.APIError{Status: http.StatusNotFound}
	}
	return e, nil
}

func (f *fetcher) DownloadRelease(_ context.Context, kind, version, dst string, max int64) error {
	b, ok := f.files[kind+"/"+version]
	if !ok {
		return &client.APIError{Status: http.StatusNotFound}
	}
	if int64(len(b)) > max {
		return errors.New("zu groß")
	}
	return os.WriteFile(dst, b, 0o600)
}

type platform struct {
	check   func(exe string) (release.SelfCheck, error)
	started []string
	removed int
	running bool
}

func (p *platform) SelfCheck(_ context.Context, exe string) (release.SelfCheck, error) {
	return p.check(exe)
}
func (p *platform) StartGuard(exe string) error { p.started = append(p.started, exe); return nil }
func (p *platform) RemoveGuard() error          { p.removed++; return nil }
func (p *platform) GuardRunning() bool          { return p.running }

type sink struct{ results []protocol.Result }

func (s *sink) Put(r protocol.Result) error { s.results = append(s.results, r); return nil }

// runtimeZip baut ein kleines, gültiges Laufzeitpaket. tamper ändert eine
// Datei nach dem Erzeugen des Manifests.
func runtimeZip(t *testing.T, path, version string, tamper bool) runner.Pin {
	t.Helper()
	files := map[string][]byte{
		"pwsh/pwsh.exe":   []byte("pwsh " + version),
		"pwsh/System.dll": []byte("dll"),
		"module/Microsoft.WinGet.Client/Microsoft.WinGet.Client.psd1": []byte("@{}"),
	}
	m := runner.Manifest{Version: version, Files: map[string]runner.FileEntry{}}
	for p, b := range files {
		m.Files[p] = runner.FileEntry{Size: int64(len(b)), SHA256: runner.SHA256(b)}
	}
	mb, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		files["pwsh/System.dll"] = []byte("DLL")
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	add := func(name string, b []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	add(runner.ManifestFile, mb)
	for p, b := range files {
		add(p, b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	pin, err := runner.PinFromZip(path)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

type env struct {
	t       *testing.T
	root    string
	priv    ed25519.PrivateKey
	u       *Updater
	fetch   *fetcher
	plat    *platform
	exe     string
	curPin  runner.Pin
	scripts string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	exe := filepath.Join(root, "Programme", "winfleet-agent.exe")
	os.MkdirAll(filepath.Dir(exe), 0o700)
	os.WriteFile(exe, []byte("agent 0.8.0"), 0o700)
	curZip := filepath.Join(root, "cur.zip")
	cur := runtimeZip(t, curZip, "1.0.0", false)
	if _, err := runner.InstallRuntime(filepath.Join(root, "rt"), curZip, cur, fakeDirs{}); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, root: root, priv: priv, exe: exe, curPin: cur, scripts: strings.Repeat("5", 64),
		fetch: &fetcher{manifests: map[string]release.Envelope{}, files: map[string][]byte{}}}
	e.plat = &platform{}
	e.u = &Updater{Files: NewFiles(filepath.Join(root, "state"), filepath.Join(root, "upd"), filepath.Join(root, "rtzip")),
		RuntimeBase: filepath.Join(root, "rt"), Version: "0.8.0", Pin: cur, Exe: exe, Key: pub, Fetch: e.fetch, Dirs: fakeDirs{},
		Platform: e.plat, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return e
}

func (e *env) sign(v any) release.Envelope {
	b, err := release.Marshal(v)
	if err != nil {
		e.t.Fatal(err)
	}
	return release.Envelope{Payload: b, Signature: release.Sign(e.priv, b)}
}

// publish legt ein Agent-Release auf den „Server“. Der Selbsttest der neuen
// Datei meldet, was das Manifest verspricht.
func (e *env) publish(version string, body []byte, pin runner.Pin) release.Agent {
	ref := release.RuntimeRef{Version: pin.Version, ZipSHA256: pin.ZipSHA256, ManifestSHA256: pin.ManifestSHA256}
	a := release.Agent{Kind: release.KindAgent, Version: version, MinVersion: "0.7.0", File: release.AgentFile, Size: int64(len(body)),
		SHA256: runner.SHA256(body), ScriptsSHA256: e.scripts, Runtime: ref, Created: time.Now()}
	e.fetch.manifests["agent/"+version] = e.sign(a)
	e.fetch.files["agent/"+version] = body
	e.plat.check = func(string) (release.SelfCheck, error) {
		return release.SelfCheck{Version: a.Version, Runtime: a.Runtime, ScriptsSHA256: e.scripts}, nil
	}
	return a
}

func (e *env) publishRuntime(path string, pin runner.Pin) {
	b, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	r := release.Runtime{Kind: release.KindRuntime, Version: pin.Version, File: release.RuntimeFile(pin.Version), Size: int64(len(b)),
		SHA256: pin.ZipSHA256, ManifestSHA256: pin.ManifestSHA256, Created: time.Now()}
	e.fetch.manifests["runtime/"+pin.Version] = e.sign(r)
	e.fetch.files["runtime/"+pin.Version] = b
}

func code(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || Code(err) != want {
		t.Fatalf("erwartet %s, bekommen %v (%s)", want, err, Code(err))
	}
}

func TestPrepareRejects(t *testing.T) {
	ctx := context.Background()
	id := protocol.NewID()

	t.Run("falsch signiert", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		env := e.fetch.manifests["agent/0.8.1"]
		env.Signature = release.Sign(other, env.Payload)
		e.fetch.manifests["agent/0.8.1"] = env
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeSignature)
		if e.u.Busy() || len(e.plat.started) != 0 {
			t.Error("nach Ablehnung kein Stand und kein Wächter")
		}
	})
	t.Run("ältere Version gültig signiert", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.7.5", []byte("agent 0.7.5"), e.curPin)
		code(t, e.u.Prepare(ctx, id, "0.7.5"), protocol.ErrCodeNotNewer)
		code(t, e.u.Prepare(ctx, id, "0.8.0"), protocol.ErrCodeNotNewer)
	})
	t.Run("Manifest für andere Version", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.9.0", []byte("agent 0.9.0"), e.curPin)
		e.fetch.manifests["agent/0.8.1"] = e.fetch.manifests["agent/0.9.0"]
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeManifest)
	})
	t.Run("unter Mindestversion", func(t *testing.T) {
		e := newEnv(t)
		e.u.Version = "0.6.0"
		e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeBelowMinVersion)
	})
	t.Run("veränderte Datei", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
		e.fetch.files["agent/0.8.1"] = []byte("agent 0.8.X")
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeIntegrity)
		if _, err := os.Stat(e.u.Files.NewExe); err == nil {
			t.Error("veränderte Datei liegt noch da")
		}
	})
	t.Run("fremdes Laufzeitpaket", func(t *testing.T) {
		e := newEnv(t)
		pinA := runtimeZip(t, filepath.Join(e.root, "a.zip"), "1.0.1", false)
		pinB := runtimeZip(t, filepath.Join(e.root, "b.zip"), "1.0.1", false)
		os.WriteFile(filepath.Join(e.root, "b2.zip"), []byte("x"), 0o600)
		e.publish("0.8.1", []byte("agent 0.8.1"), pinA)
		// Der Server hat unter 1.0.1 ein anderes, gültig signiertes Paket.
		bPath := filepath.Join(e.root, "b.zip")
		zipBytes, _ := os.ReadFile(bPath)
		zipBytes = append(zipBytes, 0) // andere Prüfsumme
		os.WriteFile(bPath, zipBytes, 0o600)
		pinB.ZipSHA256 = runner.SHA256(zipBytes)
		e.publishRuntime(bPath, pinB)
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeRuntimeMismatch)
		if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.1")); err == nil {
			t.Error("fremdes Laufzeitpaket entpackt")
		}
	})
	t.Run("Laufzeitpaket mit veränderter DLL", func(t *testing.T) {
		e := newEnv(t)
		p := filepath.Join(e.root, "t.zip")
		pin := runtimeZip(t, p, "1.0.1", true)
		e.publish("0.8.1", []byte("agent 0.8.1"), pin)
		e.publishRuntime(p, pin)
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeIntegrity)
		if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.1")); err == nil {
			t.Error("verändertes Laufzeitpaket liegt im Laufzeitordner")
		}
	})
	t.Run("gleiche Laufzeitversion, anderer Inhalt", func(t *testing.T) {
		e := newEnv(t)
		other := e.curPin
		other.ZipSHA256 = strings.Repeat("a", 64)
		e.publish("0.8.1", []byte("agent 0.8.1"), other)
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeRuntimeMismatch)
	})
	t.Run("Selbsttest passt nicht", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
		e.plat.check = func(string) (release.SelfCheck, error) {
			return release.SelfCheck{Version: "0.8.1", ScriptsSHA256: e.scripts}, nil
		}
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeSelfCheck)
	})
	t.Run("unbekannt", func(t *testing.T) {
		e := newEnv(t)
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeReleaseNotFound)
	})
	t.Run("ohne Schlüssel", func(t *testing.T) {
		e := newEnv(t)
		e.u.Key = nil
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodeNoReleaseKey)
	})
	t.Run("schon gescheitert", func(t *testing.T) {
		e := newEnv(t)
		e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
		AddFailed(e.u.Files.Failed, FailedVersion{Version: "0.8.1"})
		code(t, e.u.Prepare(ctx, id, "0.8.1"), protocol.ErrCodePreviouslyFailed)
	})
}

// guardFor baut einen Wächter mit Uhr, die bei jedem Warten vorrückt.
func guardFor(e *env, svc *fakeSvc, clock *time.Time) *Guard {
	return &Guard{Files: e.u.Files, Svc: svc, Replace: copyReplace, BootTime: func() time.Time { return time.Time{} },
		RemoveTask: func() error { return nil }, Log: e.u.Log, Now: func() time.Time { return *clock },
		Sleep: func(_ context.Context, d time.Duration) bool {
			*clock = clock.Add(d)
			if svc.onSleep != nil {
				svc.onSleep()
			}
			return true
		}}
}

type fakeSvc struct {
	stops, starts int
	onSleep       func()
}

func (s *fakeSvc) Stop(context.Context) error { s.stops++; return nil }
func (s *fakeSvc) Start() error               { s.starts++; return nil }

func copyReplace(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o700)
}

func prepared(t *testing.T) (*env, runner.Pin) {
	t.Helper()
	e := newEnv(t)
	p := filepath.Join(e.root, "new.zip")
	pin := runtimeZip(t, p, "1.0.1", false)
	e.publish("0.8.1", []byte("agent 0.8.1"), pin)
	e.publishRuntime(p, pin)
	if err := e.u.Prepare(context.Background(), strings.Repeat("c", 32), "0.8.1"); err != nil {
		t.Fatal(err)
	}
	return e, pin
}

func TestUpdateConfirmed(t *testing.T) {
	e, pin := prepared(t)
	st, _ := LoadState(e.u.Files.State)
	if st == nil || st.Phase != PhaseStaged || st.RuntimeTo != "1.0.1" || len(e.plat.started) != 1 || e.plat.started[0] != e.u.Files.PrevExe {
		t.Fatalf("vorbereitet: %+v, Wächter %v", st, e.plat.started)
	}
	if !e.u.Busy() {
		t.Error("Warteschlange muss während des Updates stehen")
	}
	if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.1", "manifest.json")); err != nil {
		t.Error("neues Laufzeitpaket nicht entpackt")
	}

	// Der neue Agent bestätigt, während der Wächter wartet.
	newAgent := &Updater{Files: e.u.Files, RuntimeBase: e.u.RuntimeBase, Version: "0.8.1", Pin: pin, Exe: e.exe, Key: e.u.Key,
		Platform: &platform{}, Log: e.u.Log}
	newAgent.init()
	clock := time.Now()
	svc := &fakeSvc{}
	svc.onSleep = func() {
		newAgent.Contact()
		newAgent.step(&sink{})
	}
	if err := guardFor(e, svc, &clock).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.exe); string(b) != "agent 0.8.1" {
		t.Fatalf("Datei nicht getauscht: %q", b)
	}
	st, _ = LoadState(e.u.Files.State)
	if st.Phase != PhaseDone || svc.stops != 1 || svc.starts != 1 {
		t.Fatalf("Stand %s, Stopps %d, Starts %d", st.Phase, svc.stops, svc.starts)
	}
	s := &sink{}
	if !newAgent.step(s) {
		t.Fatal("Update nicht abgeschlossen")
	}
	if len(s.results) != 1 || s.results[0].Status != protocol.AckDone || s.results[0].CommandID != st.CommandID {
		t.Fatalf("Ergebnis: %+v", s.results)
	}
	var d protocol.AgentUpdateData
	json.Unmarshal(s.results[0].Data, &d)
	if d.From != "0.8.0" || d.To != "0.8.1" || d.RuntimeTo != "1.0.1" {
		t.Errorf("Daten: %+v", d)
	}
	if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.0")); err == nil {
		t.Error("altes Laufzeitpaket nach Bestätigung nicht gelöscht")
	}
	if newAgent.Busy() {
		t.Error("Stand nicht gelöscht")
	}
	if _, err := os.Stat(e.u.Files.UpdateDir); err == nil {
		t.Error("Update-Ordner nicht aufgeräumt")
	}
}

func TestUpdateRollback(t *testing.T) {
	e, _ := prepared(t)
	clock := time.Now()
	svc := &fakeSvc{}
	if err := guardFor(e, svc, &clock).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(e.exe); string(b) != "agent 0.8.0" {
		t.Fatalf("alte Datei nicht zurück: %q", b)
	}
	st, _ := LoadState(e.u.Files.State)
	if st.Phase != PhaseRolledBack || st.Code() != protocol.ErrCodeRolledBack || svc.starts != 2 {
		t.Fatalf("Stand %+v, Starts %d", st, svc.starts)
	}
	// Die alte Version meldet den Rücksprung und räumt das neue
	// Laufzeitpaket ab; das eigene bleibt.
	s := &sink{}
	if !e.u.step(s) {
		t.Fatal("nicht abgeschlossen")
	}
	if len(s.results) != 1 || s.results[0].Status != protocol.AckFailed || s.results[0].Error != protocol.ErrCodeRolledBack {
		t.Fatalf("Ergebnis %+v", s.results)
	}
	if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.1")); err == nil {
		t.Error("Laufzeitpaket der gescheiterten Version liegt noch")
	}
	if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.0", "manifest.json")); err != nil {
		t.Error("eigenes Laufzeitpaket fehlt")
	}
	code(t, e.u.Prepare(context.Background(), protocol.NewID(), "0.8.1"), protocol.ErrCodePreviouslyFailed)
}

func TestGuardAfterReboot(t *testing.T) {
	e, _ := prepared(t)
	st, _ := LoadState(e.u.Files.State)
	swapped := time.Now().Add(-time.Hour)
	st.Phase, st.SwappedAt, st.Deadline = PhaseTrial, swapped, swapped.Add(5*time.Minute)
	copyReplace(e.u.Files.NewExe, e.exe)
	SaveState(e.u.Files.State, *st)

	clock := time.Now()
	start := clock
	svc := &fakeSvc{}
	g := guardFor(e, svc, &clock)
	g.BootTime = func() time.Time { return swapped.Add(time.Minute) }
	if err := g.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Ohne Bestätigung nach der neuen Probezeit zurück, nicht sofort.
	if clock.Sub(start) < 10*time.Minute {
		t.Errorf("Probezeit nach Neustart zu kurz: %s", clock.Sub(start))
	}
	if b, _ := os.ReadFile(e.exe); string(b) != "agent 0.8.0" {
		t.Errorf("nicht zurückgesetzt: %q", b)
	}
}

func TestStagedWithoutGuard(t *testing.T) {
	e, _ := prepared(t)
	clock := time.Now()
	e.u.Now = func() time.Time { return clock }
	s := &sink{}
	if e.u.step(s) {
		t.Fatal("bricht vor Ablauf der Wartezeit ab")
	}
	clock = clock.Add(4 * time.Minute)
	if !e.u.step(s) || len(s.results) != 1 || s.results[0].Error != protocol.ErrCodeGuardFailed {
		t.Fatalf("Ergebnis %+v", s.results)
	}
	if _, err := os.Stat(filepath.Join(e.root, "rt", "1.0.1")); err == nil {
		t.Error("neues Laufzeitpaket nicht entfernt")
	}
	// Ein gescheiterter Wächter sperrt die Version nicht.
	if list, _ := LoadFailed(e.u.Files.Failed); len(list) != 0 {
		t.Errorf("Version gesperrt: %+v", list)
	}
}

func TestInterruptHook(t *testing.T) {
	e, _ := prepared(t)
	st, _ := LoadState(e.u.Files.State)
	if in, ok := e.u.InterruptHook(protocol.Command{ID: st.CommandID, Name: protocol.CmdAgentUpdate}); !ok || !in.Skip {
		t.Error("unterbrochener Auftrag des laufenden Updates muss sein Ergebnis selbst liefern")
	}
	if _, ok := e.u.InterruptHook(protocol.Command{ID: protocol.NewID(), Name: protocol.CmdAgentUpdate}); ok {
		t.Error("fremder Auftrag")
	}
	if _, ok := e.u.InterruptHook(protocol.Command{ID: st.CommandID, Name: protocol.CmdRunNow}); ok {
		t.Error("anderer Befehl")
	}
}

func TestReplaceFile(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "a.exe"), filepath.Join(dir, "b.exe")
	os.WriteFile(src, []byte("neu"), 0o600)
	os.WriteFile(dst, []byte("alt"), 0o600)
	if err := ReplaceFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, []byte("neu")) {
		t.Errorf("Inhalt %q", b)
	}
	if _, err := os.Stat(dst + ".neu"); err == nil {
		t.Error("Zwischendatei liegt noch")
	}
	if !strings.Contains(taskXML(`C:\P&Q\x.exe`), `C:\P&amp;Q\x.exe`) {
		t.Error("Pfad in der Aufgabe nicht maskiert")
	}
}

// TestStepDuringPrepare: Ein Heartbeat weckt step mitten in der
// Vorbereitung. Noch gibt es keinen Stand; step darf upd\ trotzdem nicht
// aufräumen (VM-Probe B2: Wächter fand die neue Datei nicht mehr).
func TestStepDuringPrepare(t *testing.T) {
	e := newEnv(t)
	a := e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
	var s sink
	e.plat.check = func(string) (release.SelfCheck, error) {
		done := make(chan bool)
		go func() { done <- e.u.step(&s) }()
		<-done
		return release.SelfCheck{Version: a.Version, Runtime: a.Runtime, ScriptsSHA256: e.scripts}, nil
	}
	if err := e.u.Prepare(context.Background(), protocol.NewID(), "0.8.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.u.Files.NewExe); err != nil {
		t.Fatalf("neue Datei nach step weg: %v", err)
	}
	if _, err := os.Stat(e.u.Files.PrevExe); err != nil {
		t.Fatalf("eigene Kopie fehlt: %v", err)
	}
	if !e.u.Busy() || len(e.plat.started) != 1 {
		t.Fatal("Stand und Wächter erwartet")
	}
}
