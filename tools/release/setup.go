package main

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// setupCmd schreibt das Setup-Manifest für ein schon gebautes MSI, etwa für
// ein Release von vor dem Setup-Download. Signiert wird es wie die anderen
// Manifeste auf dem Offline-Rechner; Agent und Laufzeitpaket bleiben, wie
// sie sind.
func setupCmd(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("genau ein Release-Ordner nötig")
	}
	if _, err := os.Stat(filepath.Join("installer", "Read-MsiInfo.ps1")); err != nil {
		return errors.New("im Wurzelordner des Repositorys ausführen")
	}
	dir := fs.Arg(0)
	items, err := scan(dir)
	if err != nil {
		return err
	}
	var agent *release.Agent
	for _, it := range items {
		switch it.kind {
		case release.KindAgent:
			if agent != nil {
				return errors.New("mehr als ein Agent-Manifest im Ordner")
			}
			a := it.agent
			agent = &a
		case release.KindSetup:
			return fmt.Errorf("%s gibt es schon; ein Manifest wird nie überschrieben", it.name)
		}
	}
	if agent == nil {
		return errors.New("kein Agent-Manifest im Ordner")
	}
	if err := checkFile(filepath.Join(dir, agent.File), agent.Size, agent.SHA256); err != nil {
		return err
	}
	rtZip := filepath.Join(dir, release.RuntimeFile(agent.Runtime.Version))
	if _, err := os.Stat(rtZip); err != nil {
		rtZip = filepath.Join("dist", "runtime", release.RuntimeFile(agent.Runtime.Version))
	}
	sm, err := writeSetup(dir, *agent, rtZip)
	if err != nil {
		return err
	}
	if err := writeSums(dir); err != nil {
		return err
	}
	fmt.Printf("Setup-Manifest %s\n  %s (%d Byte)\n  SHA-256 %s\n", release.ManifestFile(release.KindSetup, sm.Version), sm.File, sm.Size, sm.SHA256)
	fmt.Println("Nächster Schritt: setup-Manifest und MSI auf den Offline-Rechner bringen und dort signieren:")
	fmt.Printf("  winfleet-release.exe sign -key <Pfad zum Schlüssel> <Ordner %s>\n", filepath.Base(dir))
	return nil
}

// writeSetup prüft das MSI im Release-Ordner gegen Agent-Datei und
// Laufzeitpaket und schreibt das Setup-Manifest.
func writeSetup(dir string, am release.Agent, runtimeZip string) (release.Setup, error) {
	msi := filepath.Join(dir, release.SetupFile(am.Version))
	if err := checkMsi(msi, am.Version, map[string]string{
		release.AgentFile: filepath.Join(dir, am.File),
		release.RuntimeFile(am.Runtime.Version): runtimeZip,
	}); err != nil {
		return release.Setup{}, fmt.Errorf("%s: %w", filepath.Base(msi), err)
	}
	rtSum, _, err := fileSum(runtimeZip)
	if err != nil {
		return release.Setup{}, err
	}
	if rtSum != am.Runtime.ZipSHA256 {
		return release.Setup{}, fmt.Errorf("%s passt nicht zum Agent-Manifest", filepath.Base(runtimeZip))
	}
	sum, size, err := fileSum(msi)
	if err != nil {
		return release.Setup{}, err
	}
	sm := release.Setup{Kind: release.KindSetup, Version: am.Version, File: release.SetupFile(am.Version), Size: size, SHA256: sum,
		AgentSHA256: am.SHA256, RuntimeVersion: am.Runtime.Version, RuntimeSHA256: am.Runtime.ZipSHA256,
		Created: time.Now().UTC().Truncate(time.Second)}
	if err := sm.Validate(); err != nil {
		return sm, err
	}
	p := filepath.Join(dir, release.ManifestFile(release.KindSetup, am.Version))
	if _, err := os.Stat(p); err == nil {
		return sm, fmt.Errorf("%s gibt es schon; ein Manifest wird nie überschrieben", filepath.Base(p))
	}
	return sm, writeManifest(dir, release.KindSetup, am.Version, sm)
}

type msiInfo struct {
	ProductVersion string `json:"product_version"`
	Files          []struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		MD5  string `json:"md5"`
	} `json:"files"`
}

// checkMsi liest das MSI nur lesend (Windows Installer, ohne Installation)
// und verlangt genau die erwarteten Dateien mit gleichem Inhalt.
func checkMsi(msi, version string, want map[string]string) error {
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join("installer", "Read-MsiInfo.ps1"), "-Msi", msi).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("MSI nicht lesbar: %s", bytes.TrimSpace(ee.Stderr))
		}
		return err
	}
	var info msiInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("Angaben zum MSI: %w", err)
	}
	if info.ProductVersion != version {
		return fmt.Errorf("Produktversion %q statt %s", info.ProductVersion, version)
	}
	if len(info.Files) != len(want) {
		return fmt.Errorf("%d Dateien statt %d", len(info.Files), len(want))
	}
	for _, f := range info.Files {
		src, ok := want[f.Name]
		if !ok {
			return fmt.Errorf("unerwartete Datei %q", f.Name)
		}
		sum, size, err := md5Sum(src)
		if err != nil {
			return err
		}
		if size != f.Size || sum != f.MD5 {
			return fmt.Errorf("%s im MSI weicht von %s ab", f.Name, src)
		}
	}
	return nil
}

func md5Sum(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := md5.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// buildMsi baut das MSI mit installer\Build-Msi.ps1 in den Release-Ordner.
func buildMsi(dir string) error {
	fmt.Println("Baue MSI …")
	return run(nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join("installer", "Build-Msi.ps1"), "-Release", dir)
}
