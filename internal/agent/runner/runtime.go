package runner

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Pin nennt das Laufzeitpaket, das zu diesem Agent-Release gehört. Der Agent
// nutzt nur dieses Paket (Kopplung, siehe Projektplan).
type Pin struct {
	Version        string `json:"version"`
	ZipSHA256      string `json:"zip_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// Valid prüft die Form.
func (p Pin) Valid() error {
	if !validDotted(p.Version) {
		return errors.New("Laufzeitpaket: Version ungültig")
	}
	if len(p.ZipSHA256) != 64 || len(p.ManifestSHA256) != 64 {
		return errors.New("Laufzeitpaket: Prüfsummen fehlen")
	}
	return nil
}

func validDotted(v string) bool {
	for _, part := range strings.Split(v, ".") {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// Feste Pfade im Laufzeitpaket.
const (
	pwshRel   = "pwsh/pwsh.exe"
	moduleDir = "module"
	moduleRel = "module/Microsoft.WinGet.Client/Microsoft.WinGet.Client.psd1"
)

// MaxRuntimeBytes begrenzt das entpackte Laufzeitpaket.
const MaxRuntimeBytes = 1 << 30

// Runtime ist ein entpacktes, geprüftes Laufzeitpaket.
type Runtime struct {
	Dir      string
	Pin      Pin
	manifest Manifest
}

// Pwsh ist der absolute Pfad zu pwsh.exe.
func (r *Runtime) Pwsh() string { return filepath.Join(r.Dir, filepath.FromSlash(pwshRel)) }

// ModulePath ist der einzige Eintrag in PSModulePath.
func (r *Runtime) ModulePath() string { return filepath.Join(r.Dir, moduleDir) }

// ModuleManifest ist der absolute Pfad zur psd1 des Winget-Moduls.
func (r *Runtime) ModuleManifest() string { return filepath.Join(r.Dir, filepath.FromSlash(moduleRel)) }

// OpenRuntime liest das Manifest aus dir und prüft es gegen den Pin. Die
// Dateien selbst prüft Verify vor jedem Lauf.
func OpenRuntime(dir string, pin Pin) (*Runtime, error) {
	if err := pin.Valid(); err != nil {
		return nil, err
	}
	m, err := readPinnedManifest(dir, pin)
	if err != nil {
		return nil, err
	}
	for _, need := range []string{pwshRel, moduleRel} {
		if _, ok := m.Files[need]; !ok {
			return nil, fmt.Errorf("%w: %s fehlt im Laufzeitpaket", ErrIntegrity, need)
		}
	}
	return &Runtime{Dir: dir, Pin: pin, manifest: m}, nil
}

func readPinnedManifest(dir string, pin Pin) (Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: Manifest: %v", ErrIntegrity, err)
	}
	if SHA256(b) != pin.ManifestSHA256 {
		return Manifest{}, fmt.Errorf("%w: Manifest passt nicht zum Agent-Release", ErrIntegrity)
	}
	m, err := ParseManifest(b)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: Manifest: %v", ErrIntegrity, err)
	}
	if m.Version != pin.Version {
		return Manifest{}, fmt.Errorf("%w: Manifest nennt Version %s statt %s", ErrIntegrity, m.Version, pin.Version)
	}
	return m, nil
}

// Verify prüft jede Datei gegen das Manifest. Auch das Manifest wird neu
// gelesen, damit ein ausgetauschtes Manifest auffällt.
func (r *Runtime) Verify() error {
	m, err := readPinnedManifest(r.Dir, r.Pin)
	if err != nil {
		return err
	}
	return m.Verify(r.Dir, ManifestFile)
}

// TreeChecker prüft die Rechte eines Ordners samt Inhalt.
type TreeChecker interface {
	CheckTree(root string) error
}

// DirMaker legt einen Ordner mit geschützten Rechten an.
type DirMaker interface {
	EnsureDir(path string) error
}

// InstallRuntime entpackt das Laufzeitpaket zipPath nach base\<version>,
// falls es dort noch nicht vollständig und unverändert liegt. Die Prüfsumme
// des ZIP muss zum Pin passen, bevor irgendetwas entpackt wird.
func InstallRuntime(base, zipPath string, pin Pin, dirs DirMaker) (*Runtime, error) {
	if err := pin.Valid(); err != nil {
		return nil, err
	}
	dst := filepath.Join(base, pin.Version)
	if rt, err := OpenRuntime(dst, pin); err == nil && rt.Verify() == nil {
		return rt, nil
	}
	sum, _, err := hashFile(zipPath)
	if err != nil {
		return nil, err
	}
	if sum != pin.ZipSHA256 {
		return nil, fmt.Errorf("%w: Laufzeitpaket %s passt nicht zum Agent-Release", ErrIntegrity, filepath.Base(zipPath))
	}
	if err := dirs.EnsureDir(base); err != nil {
		return nil, err
	}
	tmp := dst + ".neu"
	if err := os.RemoveAll(tmp); err != nil {
		return nil, err
	}
	if err := ExtractZip(zipPath, tmp, MaxRuntimeBytes); err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	rt, err := OpenRuntime(tmp, pin)
	if err == nil {
		err = rt.Verify()
	}
	if err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	if err := os.RemoveAll(dst); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return nil, err
	}
	return OpenRuntime(dst, pin)
}

// PinFromZip liest Version und Prüfsummen aus einem Laufzeitpaket. Das
// prüft nichts gegen einen Pin; tools/release baut daraus den Pin.
func PinFromZip(zipPath string) (Pin, error) {
	var p Pin
	sum, _, err := hashFile(zipPath)
	if err != nil {
		return p, err
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return p, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != ManifestFile {
			continue
		}
		if f.UncompressedSize64 > 64<<20 {
			return p, fmt.Errorf("%w: Manifest zu groß", ErrIntegrity)
		}
		rc, err := f.Open()
		if err != nil {
			return p, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		if err != nil {
			return p, err
		}
		m, err := ParseManifest(b)
		if err != nil {
			return p, err
		}
		p = Pin{Version: m.Version, ZipSHA256: sum, ManifestSHA256: SHA256(b)}
		return p, p.Valid()
	}
	return p, fmt.Errorf("%w: %s fehlt im Paket", ErrIntegrity, ManifestFile)
}

// RemoveOtherRuntimes löscht Laufzeitpakete außer keep (nach erfolgreichem
// Wechsel, damit die Platte nicht vollläuft).
func RemoveOtherRuntimes(base, keep string) error {
	entries, err := os.ReadDir(base)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	for _, e := range entries {
		if e.Name() != keep {
			errs = append(errs, os.RemoveAll(filepath.Join(base, e.Name())))
		}
	}
	return errors.Join(errs...)
}
