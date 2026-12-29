package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/runtimepin"
	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

const modulePath = "github.com/Schlotti73/WinFleet"

type buildOpts struct {
	version, minVersion string
	runtimeZip          string
	out                 string
	notes               string
	skipTests           bool
	noMsi               bool
	// Nur für VM-Proben (verlangen testKey):
	testKey       string // Test-Build, der diesem Schlüssel vertraut
	testReserve   string // Notfallschlüssel des Test-Builds (E27)
	noReserve     bool   // ausdrücklich ohne Notfallschlüssel bauen
	brokenForTest bool   // Agent, der absichtlich nie den Server erreicht
	brokenServer  bool   // Server, der eine Migration vortäuscht und nie bereit ist
	pinFile       string // anderer Pin als der des Laufzeitpakets
	noRuntime     bool   // Laufzeitpaket nicht in den Release-Ordner legen
	removeLimit   string // Zeitlimit von software.remove (E40) statt 30 Minuten
	backupGrace   string // Wartezeit eines Agent-Updates auf die Sicherung (I7) statt 30 Minuten
}

func buildCmd(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	var o buildOpts
	fs.StringVar(&o.version, "version", "", "Version des Agents, z. B. 0.8.0")
	fs.StringVar(&o.minVersion, "min-version", "", "kleinste Agent-Version, die auf dieses Release wechseln darf")
	fs.StringVar(&o.runtimeZip, "runtime-zip", "", "Laufzeitpaket (Standard: das aus runtime.json in dist/runtime)")
	fs.StringVar(&o.out, "out", "", "Zielordner (Standard: dist/release/<version>)")
	fs.StringVar(&o.notes, "notes", "", "kurze Notiz im Manifest")
	fs.BoolVar(&o.skipTests, "skip-tests", false, "Tests nicht ausführen")
	fs.BoolVar(&o.noMsi, "no-msi", false, "kein MSI und kein Setup-Manifest bauen (Test-Builds nie)")
	fs.StringVar(&o.testKey, "test-key", "", "nur VM-Probe: Test-Build, der diesem öffentlichen Schlüssel (Hex) vertraut")
	fs.StringVar(&o.testReserve, "test-reserve", "", "nur VM-Probe: Notfallschlüssel (Hex) des Test-Builds")
	fs.BoolVar(&o.noReserve, "no-reserve", false, "ohne Notfallschlüssel bauen (nur vor dessen Erzeugung, E27)")
	fs.BoolVar(&o.brokenForTest, "broken-for-test", false, "nur VM-Probe: Agent, der nie den Server erreicht (Rücksprung)")
	fs.BoolVar(&o.brokenServer, "broken-server-for-test", false, "nur VM-Probe: Server, der eine Migration vortäuscht und sich nie bereit meldet (Rücksprung)")
	fs.StringVar(&o.pinFile, "pin-file", "", "nur VM-Probe: Pin aus dieser Datei statt aus dem Laufzeitpaket")
	fs.BoolVar(&o.noRuntime, "no-runtime-package", false, "Laufzeitpaket nicht in den Release-Ordner legen")
	fs.StringVar(&o.backupGrace, "backup-grace-for-test", "", "nur VM-Probe: so lange wartet ein Agent-Update auf eine laufende Sicherung (statt 30m), etwa 2m")
	fs.StringVar(&o.removeLimit, "remove-limit-for-test", "", "nur VM-Probe: Zeitlimit für das Entfernen eines Programms (statt 30m), etwa 2m")
	fs.Parse(args)
	return build(o)
}

func build(o buildOpts) error {
	if !protocol.ValidVersion(o.version) || !protocol.ValidVersion(o.minVersion) {
		return errors.New("-version und -min-version im Format 1.2.3 nötig")
	}
	if release.Compare(o.minVersion, o.version) >= 0 {
		return errors.New("-min-version muss kleiner sein als -version")
	}
	if o.testKey == "" && (o.brokenForTest || o.brokenServer || o.pinFile != "" || o.backupGrace != "" || o.removeLimit != "") {
		return errors.New("-broken-for-test, -broken-server-for-test, -pin-file, -backup-grace-for-test und -remove-limit-for-test nur mit -test-key")
	}
	for name, v := range map[string]string{"-backup-grace-for-test": o.backupGrace, "-remove-limit-for-test": o.removeLimit} {
		if d, err := time.ParseDuration(v); v != "" && (err != nil || d <= 0) {
			return errors.New(name + ": Dauer wie 2m nötig")
		}
	}
	if o.testReserve != "" && o.testKey == "" {
		return errors.New("-test-reserve nur mit -test-key")
	}
	if o.testKey == "" && !o.noReserve {
		if _, err := trust.ReserveKey(); err != nil {
			return fmt.Errorf("%w; erst auf dem Signier-Rechner keygen -reserve ausführen und release_ed25519_reserve.pub einchecken (oder -no-reserve)", err)
		}
	}
	if o.testKey != "" {
		if _, err := parsePub(o.testKey); err != nil {
			return err
		}
		fmt.Println("ACHTUNG: Test-Build. Er vertraut nur dem Testschlüssel und gehört nie auf echte PCs.")
	}
	if _, err := os.Stat("go.mod"); err != nil {
		return errors.New("im Wurzelordner des Repositorys ausführen")
	}
	if o.out == "" {
		o.out = filepath.Join("dist", "release", o.version)
	}
	if o.runtimeZip == "" {
		p, err := runtimepin.Pin()
		if err != nil {
			return err
		}
		o.runtimeZip = filepath.Join("dist", "runtime", release.RuntimeFile(p.Version))
	}
	pin, err := runner.PinFromZip(o.runtimeZip)
	if err != nil {
		return fmt.Errorf("Laufzeitpaket %s: %w", o.runtimeZip, err)
	}
	zipPin := pin
	if o.pinFile != "" {
		b, err := os.ReadFile(o.pinFile)
		if err != nil {
			return err
		}
		if err := protocol.DecodeStrict(bytes.NewReader(b), &pin); err != nil {
			return fmt.Errorf("%s: %w", o.pinFile, err)
		}
		if err := pin.Valid(); err != nil {
			return err
		}
	}
	if !o.skipTests {
		fmt.Println("Tests …")
		if err := run(nil, "go", "test", "./..."); err != nil {
			return fmt.Errorf("Tests fehlgeschlagen: %w", err)
		}
	}
	if _, err := os.Stat(o.out); err == nil {
		return fmt.Errorf("%s gibt es schon; ein Release wird nie überschrieben", o.out)
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return err
	}

	ld := []string{"-s", "-w", "-X", "main.Version=" + o.version,
		"-X", modulePath + "/internal/agent/runtimepin.Version=" + pin.Version,
		"-X", modulePath + "/internal/agent/runtimepin.ZipSHA256=" + pin.ZipSHA256,
		"-X", modulePath + "/internal/agent/runtimepin.ManifestSHA256=" + pin.ManifestSHA256}
	var tags []string
	if o.testKey != "" {
		tags = append(tags, "releasetestkey")
		ld = append(ld, "-X", modulePath+"/internal/agent/trust.TestKey="+o.testKey)
		if o.testReserve != "" {
			ld = append(ld, "-X", modulePath+"/internal/agent/trust.TestReserveKey="+o.testReserve)
		}
	}
	if o.brokenForTest {
		ld = append(ld, "-X", "main.brokenForTest=1")
	}
	if o.brokenServer {
		ld = append(ld, "-X", "main.brokenServerForTest=1")
	}
	if o.backupGrace != "" {
		ld = append(ld, "-X", "main.backupGraceForTest="+o.backupGrace)
	}
	if o.removeLimit != "" {
		ld = append(ld, "-X", "main.removeLimitForTest="+o.removeLimit)
	}
	agentExe := filepath.Join(o.out, release.AgentFile)
	targets := []struct{ goos, out, pkg string }{
		{"windows", agentExe, "./cmd/winfleet-agent"},
		{"windows", filepath.Join(o.out, "winfleet-server.exe"), "./cmd/winfleet-server"},
		{"linux", filepath.Join(o.out, "winfleet-server-linux-amd64"), "./cmd/winfleet-server"},
		// Datensicherung ohne Server lesen (S14); neben dem Paket.
		{"windows", filepath.Join(o.out, release.RestoreFile), "./cmd/winfleet-restore"},
		// Signier-Werkzeug für den Signier-Rechner (E26); nicht im Paket.
		{"windows", filepath.Join(o.out, "winfleet-release.exe"), "./tools/release"},
	}
	for _, t := range targets {
		fmt.Println("Baue", t.out)
		args := []string{"build", "-trimpath", "-ldflags", strings.Join(ld, " "), "-o", t.out}
		if len(tags) > 0 {
			args = append(args, "-tags", strings.Join(tags, ","))
		}
		env := []string{"CGO_ENABLED=0", "GOOS=" + t.goos, "GOARCH=amd64"}
		if err := run(env, "go", append(args, t.pkg)...); err != nil {
			return err
		}
	}

	scripts, err := runner.ScriptsSHA256(ps.FS)
	if err != nil {
		return err
	}
	sum, size, err := fileSum(agentExe)
	if err != nil {
		return err
	}
	ref := release.RuntimeRef{Version: pin.Version, ZipSHA256: pin.ZipSHA256, ManifestSHA256: pin.ManifestSHA256}
	am := release.Agent{Kind: release.KindAgent, Version: o.version, MinVersion: o.minVersion, File: release.AgentFile, Size: size,
		SHA256: sum, ScriptsSHA256: scripts, Runtime: ref, Created: time.Now().UTC().Truncate(time.Second), Notes: o.notes}
	if err := am.Validate(); err != nil {
		return err
	}
	// Die gebaute Datei muss genau das enthalten, was das Manifest nennt.
	if err := checkSelf(agentExe, am, o.testKey != ""); err != nil {
		return fmt.Errorf("Selbsttest der gebauten Agent-Datei: %w", err)
	}
	if err := writeManifest(o.out, release.KindAgent, o.version, am); err != nil {
		return err
	}
	// Server-Manifest (E29): Nur damit tauscht sich ein Server selbst.
	sv, err := serverManifest(o.out, o.version, o.notes)
	if err != nil {
		return err
	}
	if err := writeManifest(o.out, release.KindServer, o.version, sv); err != nil {
		return err
	}
	if err := writeNotices(o.out, o.runtimeZip); err != nil {
		return fmt.Errorf("Lizenzen: %w", err)
	}
	if err := writeLicense(o.out); err != nil {
		return err
	}

	if !o.noRuntime {
		if zipPin != pin {
			return errors.New("-pin-file weicht vom Laufzeitpaket ab; dann -no-runtime-package angeben")
		}
		rm, err := runtimeManifest(o.runtimeZip, zipPin)
		if err != nil {
			return err
		}
		if err := copyFile(o.runtimeZip, filepath.Join(o.out, rm.File)); err != nil {
			return err
		}
		pub, err := buildKey(o.testKey)
		if err != nil {
			return err
		}
		from, err := reuseRuntime(runtimeRoots(o.out), o.out, rm, pub)
		switch {
		case err != nil:
			return err
		case from != "":
			fmt.Printf("Laufzeitpaket %s: signiertes Manifest aus %s übernommen\n", rm.Version, from)
		default:
			if err := writeManifest(o.out, release.KindRuntime, rm.Version, rm); err != nil {
				return err
			}
		}
	}
	// Setup: nur für echte Releases. Test-Builds bauen ihr MSI in der
	// VM-Probe selbst und bekommen nie ein Setup-Manifest.
	var sm release.Setup
	if !o.noMsi && o.testKey == "" {
		if err := buildMsi(o.out); err != nil {
			return fmt.Errorf("MSI: %w", err)
		}
		if sm, err = writeSetup(o.out, am, o.runtimeZip); err != nil {
			return err
		}
	}
	if err := writeSums(o.out); err != nil {
		return err
	}
	fmt.Printf("\nRelease %s in %s\n  Agent       %s (%d Byte)\n  Laufzeit    %s (zip %s)\n  Mindestversion %s\n",
		o.version, o.out, sum, size, pin.Version, pin.ZipSHA256, o.minVersion)
	if sm.File != "" {
		fmt.Printf("  Setup       %s %s (%d Byte)\n", sm.File, sm.SHA256, sm.Size)
	}
	if tsum, _, err := fileSum(filepath.Join(o.out, "winfleet-release.exe")); err == nil {
		fmt.Printf("  Signier-Werkzeug winfleet-release.exe %s\n  (nur bei einem neuen Werkzeug auf den Signier-Rechner; dort zeigt das Menü denselben Wert)\n", tsum)
	}
	fmt.Println("Nächster Schritt: Ordner auf den Transport-Stick nach WinFleet-Releases\\" + filepath.Base(o.out) + " kopieren,")
	fmt.Println("am Signier-Rechner winfleet-release.exe starten und „Signieren und Paket erstellen“ wählen.")
	return nil
}

// runtimeInfo schreibt tools/runtime neben das ZIP.
type runtimeInfo struct {
	PwshVersion   string `json:"pwsh_version"`
	ModuleVersion string `json:"module_version"`
}

func runtimeManifest(zipPath string, pin runner.Pin) (release.Runtime, error) {
	sum, size, err := fileSum(zipPath)
	if err != nil {
		return release.Runtime{}, err
	}
	rm := release.Runtime{Kind: release.KindRuntime, Version: pin.Version, File: release.RuntimeFile(pin.Version), Size: size,
		SHA256: sum, ManifestSHA256: pin.ManifestSHA256, Created: time.Now().UTC().Truncate(time.Second)}
	if b, err := os.ReadFile(strings.TrimSuffix(zipPath, ".zip") + ".info.json"); err == nil {
		var info runtimeInfo
		if err := json.Unmarshal(b, &info); err != nil {
			return rm, fmt.Errorf("Angaben zum Laufzeitpaket: %w", err)
		}
		rm.PwshVersion, rm.ModuleVersion = info.PwshVersion, info.ModuleVersion
	}
	return rm, rm.Validate()
}

// buildKey ist der Schlüssel, mit dem die Agents dieses Builds prüfen.
// Ohne eingebauten Schlüssel gibt es nichts zu übernehmen (nil).
func buildKey(testKey string) (ed25519.PublicKey, error) {
	if testKey != "" {
		return parsePub(testKey)
	}
	k, err := trust.ReleaseKey()
	if errors.Is(err, trust.ErrNoKey) {
		return nil, nil
	}
	return k, err
}

// runtimeRoots sind die Ordner, deren Release-Ordner nach einem schon
// signierten Laufzeit-Manifest durchsucht werden.
func runtimeRoots(out string) []string {
	roots := []string{filepath.Dir(out)}
	if def := filepath.Join("dist", "release"); filepath.Clean(roots[0]) != def {
		roots = append(roots, def)
	}
	return roots
}

// reuseRuntime legt ein schon signiertes Manifest desselben Laufzeitpakets
// samt Signatur nach out, falls ein anderer Release-Ordner eines hat. Der
// Server übernimmt jede Version nur einmal und lehnt ein neu geschriebenes
// Manifest mit anderem Zeitstempel ab; das Laufzeitpaket ändert sich ja nicht.
// Genommen wird nur, was mit pub signiert ist und genau zum Paket passt;
// gibt es mehrere Fassungen, die älteste. Liefert den Ordner oder "".
func reuseRuntime(roots []string, out string, want release.Runtime, pub ed25519.PublicKey) (string, error) {
	if pub == nil {
		return "", nil
	}
	name := release.ManifestFile(release.KindRuntime, want.Version)
	var best release.Runtime
	var bestEnv release.Envelope
	var bestDir string
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			dir := filepath.Join(root, e.Name())
			if !e.IsDir() || filepath.Clean(dir) == filepath.Clean(out) {
				continue
			}
			payload, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, name+".sig"))
			if err != nil {
				continue
			}
			sig, err := release.DecodeSignature(b)
			if err != nil {
				continue
			}
			env := release.Envelope{Payload: payload, Signature: sig}
			rt, err := release.OpenRuntime(pub, env, want.Version)
			if err != nil {
				continue
			}
			if rt.Ref() != want.Ref() || rt.File != want.File || rt.Size != want.Size || rt.SHA256 != want.SHA256 {
				continue
			}
			if bestDir == "" || rt.Created.Before(best.Created) {
				best, bestEnv, bestDir = rt, env, dir
			}
		}
	}
	if bestDir == "" {
		return "", nil
	}
	if err := os.WriteFile(filepath.Join(out, name), bestEnv.Payload, 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(out, name+".sig"), release.EncodeSignature(bestEnv.Signature), 0o644); err != nil {
		return "", err
	}
	return bestDir, nil
}

func checkSelf(exe string, am release.Agent, testBuild bool) error {
	out, err := exec.Command(exe, "selfcheck").Output()
	if err != nil {
		return err
	}
	var sc release.SelfCheck
	if err := protocol.DecodeStrict(bytes.NewReader(out), &sc); err != nil {
		return err
	}
	if sc.TestBuild != testBuild {
		return fmt.Errorf("Test-Build %v statt %v", sc.TestBuild, testBuild)
	}
	return sc.Matches(am)
}

func writeManifest(dir, kind, version string, v any) error {
	b, err := release.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, release.ManifestFile(kind, version)), b, 0o644)
}

func writeSums(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var lines []string
	for _, e := range entries {
		if e.IsDir() || e.Name() == sumsFile {
			continue
		}
		sum, _, err := fileSum(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		lines = append(lines, sum+"  "+e.Name())
	}
	slices.Sort(lines)
	return os.WriteFile(filepath.Join(dir, sumsFile), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func run(env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func fileSum(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := newHash()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), n, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// serverManifest beschreibt die gebauten Server-Programme.
func serverManifest(dir, version, notes string) (release.Server, error) {
	sv := release.Server{Kind: release.KindServer, Version: version, Created: time.Now().UTC().Truncate(time.Second), Notes: notes}
	for _, f := range []struct {
		ref  *release.FileRef
		name string
	}{{&sv.Windows, release.ServerFileWindows}, {&sv.Linux, release.ServerFileLinux}} {
		sum, size, err := fileSum(filepath.Join(dir, f.name))
		if err != nil {
			return sv, err
		}
		*f.ref = release.FileRef{File: f.name, Size: size, SHA256: sum}
	}
	return sv, sv.Validate()
}
