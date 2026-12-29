package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// Fetcher holt Manifeste und Dateien vom Server. Der Server ist nur der Bote;
// vertraut wird allein der Signatur.
type Fetcher interface {
	ReleaseManifest(ctx context.Context, kind, version string) (release.Envelope, error)
	DownloadRelease(ctx context.Context, kind, version, dst string, max int64) error
}

// KeyChangeFetcher holt die Schlüsselwechsel vom Server (E27). Ein Server,
// der keine kennt, liefert eine leere Liste.
type KeyChangeFetcher interface {
	KeyChanges(ctx context.Context) ([]release.Envelope, error)
}

// Platform sind die Eingriffe in Windows, in Tests austauschbar.
type Platform interface {
	// SelfCheck startet exe mit „selfcheck“ und liest die Ausgabe.
	SelfCheck(ctx context.Context, exe string) (release.SelfCheck, error)
	// StartGuard richtet den Wächter als geplante Aufgabe ein (auch beim
	// Systemstart) und startet ihn sofort.
	StartGuard(exe string) error
	// RemoveGuard entfernt die Aufgabe; fehlt sie, ist das kein Fehler.
	RemoveGuard() error
	// GuardRunning meldet, ob gerade ein Wächter läuft.
	GuardRunning() bool
}

// Error ist ein Fehler mit Code für das Auftragsergebnis.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// Code liefert den Code eines Fehlers aus Prepare.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "internal"
}

// Updater führt Updates des laufenden Agents aus.
type Updater struct {
	Files       Files
	RuntimeBase string // rt
	Version     string // laufende Version
	Pin         runner.Pin
	Exe         string // laufende Datei
	// Key ist der eingebaute öffentliche Schlüssel; KeyErr, falls er fehlt.
	// Nach einem Schlüsselwechsel gilt der in Files.KeyState gespeicherte.
	Key    ed25519.PublicKey
	KeyErr error
	// Reserve ist der eingebaute Notfallschlüssel; nil heißt: keine
	// Schlüsselwechsel.
	Reserve  ed25519.PublicKey
	Fetch    Fetcher
	Dirs     runner.DirMaker
	Platform Platform
	Log      *slog.Logger
	Now      func() time.Time
	// StagedGrace: So lange wartet ein Agent, dessen Update vorbereitet ist,
	// auf den Wächter, bevor er abbricht (Standard 3 Minuten).
	StagedGrace time.Duration

	active    ed25519.PublicKey // geltender Schlüssel dieses Updates
	once      sync.Once
	started   time.Time
	wake      chan struct{}
	mu        sync.Mutex
	contact   bool
	guardKick time.Time
	// work hält Prepare und step auseinander. Ohne sie fand step während
	// der Vorbereitung noch keinen Stand und räumte upd\ samt der eben
	// geladenen Datei weg (VM-Probe B2: guard_failed).
	work sync.Mutex
}

func (u *Updater) init() {
	u.once.Do(func() {
		if u.Now == nil {
			u.Now = time.Now
		}
		if u.Log == nil {
			u.Log = slog.Default()
		}
		if u.StagedGrace == 0 {
			u.StagedGrace = 3 * time.Minute
		}
		u.started = u.Now()
		u.wake = make(chan struct{}, 1)
	})
}

// Prepare prüft das Release version und bereitet den Tausch vor. Danach
// startet es den Wächter. Liefert es keinen Fehler, beendet der Wächter
// gleich den Dienst; das Ergebnis entsteht aus dem Stand.
func (u *Updater) Prepare(ctx context.Context, commandID, version string) error {
	u.init()
	u.work.Lock()
	defer u.work.Unlock()
	if u.KeyErr != nil || len(u.Key) == 0 {
		return fail(protocol.ErrCodeNoReleaseKey, "kein Release-Schlüssel im Agent, Updates sind abgeschaltet")
	}
	if st, err := LoadState(u.Files.State); err != nil || st != nil {
		return fail(protocol.ErrCodeUpdateInProgress, "ein anderes Update ist noch nicht abgeschlossen")
	}
	failed, err := LoadFailed(u.Files.Failed)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(failed, func(f FailedVersion) bool { return f.Version == version }) {
		return fail(protocol.ErrCodePreviouslyFailed, "Version %s ist auf diesem PC schon gescheitert und wird nicht erneut versucht", version)
	}
	// Schon vor dem Laden ablehnen, was ohnehin nicht passt. Maßgeblich ist
	// danach die Version im signierten Manifest.
	if release.Compare(version, u.Version) <= 0 {
		return fail(protocol.ErrCodeNotNewer, "Version %s ist nicht höher als die laufende %s", version, u.Version)
	}

	// 0. Geltender Schlüssel, nach einem Wechsel der gespeicherte. Neue
	// Wechsel vom Server kommen vorher dazu (E27).
	if u.active, err = u.currentKey(ctx); err != nil {
		return err
	}

	// 1. Signatur des Manifests, vor jeder anderen Auswertung.
	env, err := u.Fetch.ReleaseManifest(ctx, release.KindAgent, version)
	if err != nil {
		return fetchError(err, "Manifest")
	}
	am, err := release.OpenAgent(u.active, env, version)
	switch {
	case errors.Is(err, release.ErrSignature):
		return fail(protocol.ErrCodeSignature, "Signatur des Manifests für %s ungültig", version)
	case err != nil:
		return fail(protocol.ErrCodeManifest, "Manifest für %s: %v", version, err)
	}
	// 2. Version strikt höher, und die laufende erfüllt die Mindestversion.
	if release.Compare(am.Version, u.Version) <= 0 {
		return fail(protocol.ErrCodeNotNewer, "Version %s ist nicht höher als die laufende %s", am.Version, u.Version)
	}
	if release.Compare(u.Version, am.MinVersion) < 0 {
		return fail(protocol.ErrCodeBelowMinVersion, "Version %s verlangt mindestens %s, hier läuft %s", am.Version, am.MinVersion, u.Version)
	}
	cur := release.RuntimeRef{Version: u.Pin.Version, ZipSHA256: u.Pin.ZipSHA256, ManifestSHA256: u.Pin.ManifestSHA256}
	if am.Runtime.Version == cur.Version && am.Runtime != cur {
		// Gleiche Version, anderer Inhalt: Der Ordner rt\<version> würde
		// überschrieben, und ein Rücksprung fände sein Paket nicht mehr.
		return fail(protocol.ErrCodeRuntimeMismatch, "Release nennt Laufzeitpaket %s mit anderem Inhalt als dem installierten", cur.Version)
	}

	for _, d := range []string{u.Files.UpdateDir, u.Files.ZipDir} {
		if err := u.Dirs.EnsureDir(d); err != nil {
			return err
		}
	}
	cleanDir(filepath.Dir(u.Files.NewExe))
	cleanDir(filepath.Dir(u.Files.PrevExe))
	os.Remove(u.Files.Confirm)

	// 3. Datei laden und gegen Größe und Prüfsumme prüfen.
	if err := os.MkdirAll(filepath.Dir(u.Files.NewExe), 0o700); err != nil {
		return err
	}
	if err := u.download(ctx, release.KindAgent, am.Version, u.Files.NewExe, am.Size, am.SHA256); err != nil {
		return err
	}

	// 4. Anderes Laufzeitpaket: signiertes Manifest prüfen, Paket laden,
	// gegen das Agent-Manifest prüfen und in einen eigenen Ordner entpacken.
	if am.Runtime != cur {
		if err := u.prepareRuntime(ctx, am.Runtime); err != nil {
			cleanDir(filepath.Dir(u.Files.NewExe))
			return err
		}
	}

	// 5. Die neue Datei muss starten und genau das enthalten, was das
	// Manifest nennt.
	sc, err := u.Platform.SelfCheck(ctx, u.Files.NewExe)
	if err == nil {
		err = sc.Matches(am)
	}
	if err != nil {
		u.discardRuntime(am.Runtime.Version)
		cleanDir(filepath.Dir(u.Files.NewExe))
		return fail(protocol.ErrCodeSelfCheck, "Selbsttest der neuen Datei: %v", err)
	}

	// 6. Eigene Datei sichern; sie dient als Wächter und für den Rücksprung.
	if err := os.MkdirAll(filepath.Dir(u.Files.PrevExe), 0o700); err != nil {
		return err
	}
	prevSum, err := copyVerified(u.Exe, u.Files.PrevExe)
	if err != nil {
		u.discardRuntime(am.Runtime.Version)
		cleanDir(filepath.Dir(u.Files.NewExe))
		return fmt.Errorf("eigene Datei sichern: %w", err)
	}
	now := u.Now().UTC()
	st := State{CommandID: commandID, Phase: PhaseStaged, From: u.Version, To: am.Version, RuntimeFrom: u.Pin.Version,
		RuntimeTo: am.Runtime.Version, Exe: u.Exe, NewSHA256: am.SHA256, PrevSHA256: prevSum, StartedAt: now}
	if err := SaveState(u.Files.State, st); err != nil {
		u.discardRuntime(am.Runtime.Version)
		cleanDir(filepath.Dir(u.Files.NewExe))
		return err
	}
	if err := u.Platform.StartGuard(u.Files.PrevExe); err != nil {
		os.Remove(u.Files.State)
		u.Platform.RemoveGuard()
		u.discardRuntime(am.Runtime.Version)
		cleanDir(filepath.Dir(u.Files.NewExe))
		return fail(protocol.ErrCodeGuardFailed, "Wächter nicht gestartet: %v", err)
	}
	u.Log.Info("Agent-Update vorbereitet, Wächter übernimmt", "von", u.Version, "nach", am.Version, "laufzeit", am.Runtime.Version)
	u.Kick()
	return nil
}

func (u *Updater) prepareRuntime(ctx context.Context, ref release.RuntimeRef) error {
	env, err := u.Fetch.ReleaseManifest(ctx, release.KindRuntime, ref.Version)
	if err != nil {
		return fetchError(err, "Manifest des Laufzeitpakets")
	}
	rm, err := release.OpenRuntime(u.active, env, ref.Version)
	switch {
	case errors.Is(err, release.ErrSignature):
		return fail(protocol.ErrCodeSignature, "Signatur des Laufzeitpakets %s ungültig", ref.Version)
	case err != nil:
		return fail(protocol.ErrCodeManifest, "Manifest des Laufzeitpakets %s: %v", ref.Version, err)
	}
	if rm.Ref() != ref {
		return fail(protocol.ErrCodeRuntimeMismatch, "Laufzeitpaket %s des Servers passt nicht zum Agent-Release", ref.Version)
	}
	zip := filepath.Join(u.Files.ZipDir, rm.File)
	if sum, n, err := fileSHA(zip); err != nil || sum != rm.SHA256 || n != rm.Size {
		os.Remove(zip)
		if err := u.download(ctx, release.KindRuntime, rm.Version, zip, rm.Size, rm.SHA256); err != nil {
			return err
		}
	}
	pin := runner.Pin{Version: ref.Version, ZipSHA256: ref.ZipSHA256, ManifestSHA256: ref.ManifestSHA256}
	if _, err := runner.InstallRuntime(u.RuntimeBase, zip, pin, u.Dirs); err != nil {
		os.Remove(zip)
		if errors.Is(err, runner.ErrIntegrity) {
			return fail(protocol.ErrCodeIntegrity, "Laufzeitpaket %s: %v", ref.Version, err)
		}
		return fmt.Errorf("Laufzeitpaket %s entpacken: %w", ref.Version, err)
	}
	return nil
}

// discardRuntime entfernt ein neu entpacktes Laufzeitpaket, aber nie das
// eigene.
func (u *Updater) discardRuntime(version string) {
	if version == "" || version == u.Pin.Version {
		return
	}
	os.RemoveAll(filepath.Join(u.RuntimeBase, version))
	os.Remove(filepath.Join(u.Files.ZipDir, release.RuntimeFile(version)))
}

func (u *Updater) download(ctx context.Context, kind, version, dst string, size int64, sum string) error {
	part := dst + ".part"
	os.Remove(part)
	if err := u.Fetch.DownloadRelease(ctx, kind, version, part, size); err != nil {
		os.Remove(part)
		return fetchError(err, "Datei")
	}
	got, n, err := fileSHA(part)
	if err != nil {
		os.Remove(part)
		return err
	}
	if n != size || got != sum {
		os.Remove(part)
		return fail(protocol.ErrCodeIntegrity, "%s %s weicht vom signierten Manifest ab", kind, version)
	}
	os.Remove(dst)
	return os.Rename(part, dst)
}

func fetchError(err error, what string) error {
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return fail(protocol.ErrCodeReleaseNotFound, "%s: Server kennt dieses Release nicht", what)
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return fail(protocol.ErrCodeDownload, "%s laden: %v", what, err)
}

func fileSHA(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// copyVerified kopiert src nach dst, schreibt durch und vergleicht die
// Prüfsummen beider Dateien.
func copyVerified(src, dst string) (string, error) {
	want, _, err := fileSHA(src)
	if err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	got, _, err := fileSHA(tmp)
	if err != nil || got != want {
		os.Remove(tmp)
		return "", errors.New("Kopie weicht vom Original ab")
	}
	os.Remove(dst)
	return want, os.Rename(tmp, dst)
}

func cleanDir(dir string) { os.RemoveAll(dir) }

// currentKey liefert den geltenden Release-Schlüssel und wendet vorher neue
// Schlüsselwechsel vom Server an. Ein angewandter Wechsel wird sofort
// dauerhaft gespeichert: Danach gilt der alte Schlüssel nie wieder, auch wenn
// ein Server die Wechsel später zurückhält. Fehler beim Abholen sind kein
// Abbruch; es gilt dann der bisherige Schlüssel.
func (u *Updater) currentKey(ctx context.Context) (ed25519.PublicKey, error) {
	cur, seq, err := release.LoadKeyState(u.Files.KeyState, u.Key)
	if err != nil {
		return nil, fmt.Errorf("gespeicherter Release-Schlüssel: %w", err)
	}
	kf, ok := u.Fetch.(KeyChangeFetcher)
	if len(u.Reserve) == 0 || !ok {
		return cur, nil
	}
	envs, err := kf.KeyChanges(ctx)
	if err != nil {
		u.Log.Warn("Schlüsselwechsel nicht abrufbar, es gilt der bisherige Schlüssel", "err", err)
		return cur, nil
	}
	next, nseq, rejected := release.Advance(cur, seq, u.Reserve, envs)
	if rejected > 0 {
		u.Log.Warn("Schlüsselwechsel abgelehnt", "anzahl", rejected)
	}
	if nseq == seq {
		return cur, nil
	}
	if err := u.Dirs.EnsureDir(filepath.Dir(u.Files.KeyState)); err != nil {
		return nil, err
	}
	if err := release.SaveKeyState(u.Files.KeyState, next, nseq); err != nil {
		return nil, fmt.Errorf("neuen Release-Schlüssel speichern: %w", err)
	}
	u.Log.Warn("Release-Schlüssel gewechselt", "wechsel", nseq)
	return next, nil
}
