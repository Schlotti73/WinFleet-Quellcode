package releases

import (
	"archive/zip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// MakeDir baut einen signierten Release-Ordner wie tools/release.
func makeDir(t *testing.T, priv ed25519.PrivateKey, version, rtVersion string) string {
	t.Helper()
	dir := t.TempDir()
	manifest := []byte(`{"version":"` + rtVersion + `","files":{}}`)
	zp := filepath.Join(dir, release.RuntimeFile(rtVersion))
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("manifest.json")
	w.Write(manifest)
	zw.Close()
	f.Close()
	zb, _ := os.ReadFile(zp)
	rm := release.Runtime{Kind: release.KindRuntime, Version: rtVersion, File: release.RuntimeFile(rtVersion), Size: int64(len(zb)),
		SHA256: sum(zb), ManifestSHA256: sum(manifest), Created: time.Now()}
	exe := []byte("agent " + version)
	os.WriteFile(filepath.Join(dir, release.AgentFile), exe, 0o600)
	am := release.Agent{Kind: release.KindAgent, Version: version, MinVersion: "0.7.0", File: release.AgentFile, Size: int64(len(exe)),
		SHA256: sum(exe), ScriptsSHA256: strings.Repeat("1", 64), Runtime: rm.Ref(), Created: time.Now()}
	for kind, v := range map[string]any{release.KindRuntime: rm, release.KindAgent: am} {
		b, err := release.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		ver := version
		if kind == release.KindRuntime {
			ver = rtVersion
		}
		name := filepath.Join(dir, release.ManifestFile(kind, ver))
		os.WriteFile(name, b, 0o600)
		os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(priv, b)), 0o600)
	}
	return dir
}

func TestImport(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: pub}
	src := makeDir(t, priv, "0.8.1", "1.0.1")
	imp, err := repo.Import(src, false)
	if err != nil || len(imp.Agents) != 1 || len(imp.Runtimes) != 1 || !imp.Verified {
		t.Fatalf("Import: %+v %v", imp, err)
	}
	e, err := repo.Envelope(release.KindAgent, "0.8.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.OpenAgent(pub, e, "0.8.1"); err != nil {
		t.Errorf("ausgeliefertes Manifest: %v", err)
	}
	f, err := repo.File(release.KindAgent, "0.8.1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "agent 0.8.1" {
		t.Errorf("Datei %q", b)
	}
	// Ein zweiter Import desselben Ordners ändert nichts.
	if _, err := repo.Import(src, false); err != nil {
		t.Errorf("erneuter Import: %v", err)
	}
	// Gleiche Version mit anderem Inhalt: nie überschreiben.
	if _, err := repo.Import(makeDir(t, priv, "0.8.1", "1.0.1"), false); err == nil {
		t.Error("Release überschrieben")
	}
	if _, err := repo.Envelope(release.KindAgent, "../0.8.1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Pfad: %v", err)
	}
	if _, err := repo.File(release.KindAgent, "0.9.9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unbekannt: %v", err)
	}
}

func TestImportRejects(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)

	t.Run("fremder Schlüssel", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		if _, err := repo.Import(makeDir(t, other, "0.8.1", "1.0.1"), false); !errors.Is(err, release.ErrSignature) {
			t.Errorf("%v", err)
		}
		if entries, _ := os.ReadDir(repo.Dir); len(entries) != 0 {
			t.Error("abgelehntes Release liegt in der Ablage")
		}
	})
	t.Run("veränderte Datei", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		os.WriteFile(filepath.Join(src, release.AgentFile), []byte("agent 0.8.X"), 0o600)
		if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "weicht") {
			t.Errorf("%v", err)
		}
		// Für VM-Proben lässt es sich ohne Prüfung einspielen; der Agent lehnt
		// es dann selbst ab.
		imp, err := repo.Import(src, true)
		if err != nil || imp.Verified {
			t.Errorf("ohne Prüfung: %+v %v", imp, err)
		}
	})
	t.Run("Laufzeitpaket fehlt", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		os.Remove(filepath.Join(src, release.ManifestFile(release.KindRuntime, "1.0.1")))
		if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "fehlt") {
			t.Errorf("%v", err)
		}
	})
	t.Run("ohne Signatur", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		os.Remove(filepath.Join(src, release.ManifestFile(release.KindAgent, "0.8.1")+".sig"))
		if _, err := repo.Import(src, true); err == nil {
			t.Error("Release ohne Signaturdatei angenommen")
		}
	})
}

// addSetup legt ein MSI und sein signiertes Setup-Manifest in einen Ordner
// aus makeDir. mod ändert das Manifest vor dem Signieren.
func addSetup(t *testing.T, priv ed25519.PrivateKey, dir, version string, mod func(*release.Setup)) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, release.ManifestFile(release.KindAgent, version)))
	if err != nil {
		t.Fatal(err)
	}
	var am release.Agent
	if err := json.Unmarshal(b, &am); err != nil {
		t.Fatal(err)
	}
	msi := []byte("msi " + version + strings.Repeat("x", 100))
	os.WriteFile(filepath.Join(dir, release.SetupFile(version)), msi, 0o600)
	sm := release.Setup{Kind: release.KindSetup, Version: version, File: release.SetupFile(version), Size: int64(len(msi)), SHA256: sum(msi),
		AgentSHA256: am.SHA256, RuntimeVersion: am.Runtime.Version, RuntimeSHA256: am.Runtime.ZipSHA256, Created: time.Now()}
	if mod != nil {
		mod(&sm)
	}
	mb, err := release.Marshal(sm)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, release.ManifestFile(release.KindSetup, version))
	os.WriteFile(name, mb, 0o600)
	os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(priv, mb)), 0o600)
	return msi
}

func TestImportSetup(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: pub}
	src := makeDir(t, priv, "0.8.1", "1.0.1")
	msi := addSetup(t, priv, src, "0.8.1", nil)
	imp, err := repo.Import(src, false)
	if err != nil || len(imp.Setups) != 1 || len(imp.Skipped) != 0 {
		t.Fatalf("Import: %+v %v", imp, err)
	}
	if v, _ := repo.Setups(); len(v) != 1 || v[0] != "0.8.1" {
		t.Errorf("Setups: %v", v)
	}
	f, s, err := repo.OpenSetup("0.8.1")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	f.Close()
	if string(got) != string(msi) || s.File != "winfleet-agent-0.8.1.msi" {
		t.Errorf("ausgeliefert %q, %+v", got, s)
	}
	if _, _, err := repo.OpenSetup("../0.8.1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Pfad: %v", err)
	}
	// Ändert jemand das MSI in der Ablage, liefert der Server es nicht mehr aus.
	stored := filepath.Join(repo.Dir, release.KindSetup, "0.8.1", release.SetupFile("0.8.1"))
	os.WriteFile(stored, append(msi[:len(msi)-1], 'y'), 0o600)
	if _, _, err := repo.OpenSetup("0.8.1"); err == nil || !strings.Contains(err.Error(), "weicht") {
		t.Errorf("verändertes MSI ausgeliefert: %v", err)
	}
	// Ohne Schlüssel keine Auslieferung.
	if _, _, err := (&Repo{Dir: repo.Dir}).OpenSetup("0.8.1"); err == nil {
		t.Error("ohne Schlüssel ausgeliefert")
	}
}

func TestImportSetupRejects(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	noSetup := func(t *testing.T, repo *Repo) {
		t.Helper()
		if v, _ := repo.Setups(); len(v) != 0 {
			t.Errorf("Setup in der Ablage: %v", v)
		}
	}

	t.Run("verändertes MSI", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		addSetup(t, priv, src, "0.8.1", nil)
		os.WriteFile(filepath.Join(src, release.SetupFile("0.8.1")), []byte("anderes msi"), 0o600)
		if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "weicht") {
			t.Errorf("%v", err)
		}
		noSetup(t, repo)
	})
	t.Run("fremd signiert", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		addSetup(t, other, src, "0.8.1", nil)
		if _, err := repo.Import(src, false); !errors.Is(err, release.ErrSignature) {
			t.Errorf("%v", err)
		}
		noSetup(t, repo)
	})
	t.Run("andere Agent-Datei", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		addSetup(t, priv, src, "0.8.1", func(s *release.Setup) { s.AgentSHA256 = strings.Repeat("9", 64) })
		if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "Agent-Datei") {
			t.Errorf("%v", err)
		}
		noSetup(t, repo)
	})
	t.Run("MSI fehlt", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		addSetup(t, priv, src, "0.8.1", nil)
		os.Remove(filepath.Join(src, release.SetupFile("0.8.1")))
		imp, err := repo.Import(src, false)
		if err != nil || len(imp.Agents) != 1 || len(imp.Setups) != 0 || len(imp.Skipped) != 1 {
			t.Errorf("%+v %v", imp, err)
		}
		noSetup(t, repo)
	})
	t.Run("ohne Prüfung", func(t *testing.T) {
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		addSetup(t, priv, src, "0.8.1", nil)
		imp, err := repo.Import(src, true)
		if err != nil || len(imp.Setups) != 0 || len(imp.Skipped) != 1 {
			t.Errorf("%+v %v", imp, err)
		}
		noSetup(t, repo)
	})
	t.Run("nachträglich", func(t *testing.T) {
		// Setup für ein schon importiertes Release (0.9.0 im Pilot): Der
		// Ordner enthält nur Setup-Manifest und MSI.
		repo := &Repo{Dir: t.TempDir(), Key: pub}
		src := makeDir(t, priv, "0.8.1", "1.0.1")
		if _, err := repo.Import(src, false); err != nil {
			t.Fatal(err)
		}
		addSetup(t, priv, src, "0.8.1", nil)
		only := t.TempDir()
		for _, n := range []string{"setup-0.8.1.json", "setup-0.8.1.json.sig", release.SetupFile("0.8.1")} {
			b, _ := os.ReadFile(filepath.Join(src, n))
			os.WriteFile(filepath.Join(only, n), b, 0o600)
		}
		if imp, err := repo.Import(only, false); err != nil || len(imp.Setups) != 1 {
			t.Errorf("%+v %v", imp, err)
		}
		// Ohne passendes Agent-Release in der Ablage geht es nicht.
		empty := &Repo{Dir: t.TempDir(), Key: pub}
		if _, err := empty.Import(only, false); err == nil || !strings.Contains(err.Error(), "erst importieren") {
			t.Errorf("%v", err)
		}
	})
}
