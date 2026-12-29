package runner

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// ErrIntegrity heißt: Eine Datei fehlt, ist zusätzlich da oder weicht ab,
// oder die Rechte stimmen nicht. Dann wird nichts ausgeführt.
var ErrIntegrity = errors.New("Integritätsprüfung fehlgeschlagen")

// ManifestFile ist der Name des Manifests im Laufzeitpaket.
const ManifestFile = "manifest.json"

// Manifest listet jede Datei eines Ordners mit Größe und SHA-256. Pfade sind
// relativ und mit Schrägstrich getrennt.
type Manifest struct {
	Version string               `json:"version"`
	Files   map[string]FileEntry `json:"files"`
}

// FileEntry beschreibt eine Datei.
type FileEntry struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Marshal liefert das Manifest mit sortierten Schlüsseln (encoding/json
// sortiert Maps), damit gleiche Inhalte gleiche Bytes ergeben.
func (m Manifest) Marshal() ([]byte, error) { return json.MarshalIndent(m, "", " ") }

// ParseManifest liest ein Manifest streng.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, err
	}
	for p := range m.Files {
		if err := checkRelPath(p); err != nil {
			return m, err
		}
	}
	return m, nil
}

// BuildManifest erzeugt das Manifest eines Ordners. exclude sind relative
// Pfade (mit Schrägstrich), die nicht aufgenommen werden.
func BuildManifest(root, version string, exclude ...string) (Manifest, error) {
	m := Manifest{Version: version, Files: map[string]FileEntry{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if slices.Contains(exclude, rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("%s: Links sind nicht erlaubt", rel)
		}
		if d.IsDir() {
			return nil
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return err
		}
		m.Files[rel] = FileEntry{Size: size, SHA256: sum}
		return nil
	})
	return m, err
}

// Verify prüft, dass root genau die Dateien des Manifests enthält, mit
// gleicher Größe und gleichem SHA-256. ignore sind relative Pfade, die im
// Ordner liegen dürfen, ohne im Manifest zu stehen (das Manifest selbst).
// Zusätzliche Dateien sind ein Fehler, denn pwsh.exe lädt DLLs aus seinem
// Ordner.
func (m Manifest) Verify(root string, ignore ...string) error {
	seen := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("%w: %s ist ein Link", ErrIntegrity, rel)
		}
		if d.IsDir() {
			return nil
		}
		if slices.Contains(ignore, rel) {
			return nil
		}
		want, ok := m.Files[rel]
		if !ok {
			return fmt.Errorf("%w: zusätzliche Datei %s", ErrIntegrity, rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() != want.Size {
			return fmt.Errorf("%w: %s hat Größe %d statt %d", ErrIntegrity, rel, info.Size(), want.Size)
		}
		sum, _, err := hashFile(p)
		if err != nil {
			return err
		}
		if sum != want.SHA256 {
			return fmt.Errorf("%w: Prüfsumme von %s weicht ab", ErrIntegrity, rel)
		}
		seen++
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrIntegrity) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	if seen != len(m.Files) {
		return fmt.Errorf("%w: %d von %d Dateien fehlen", ErrIntegrity, len(m.Files)-seen, len(m.Files))
	}
	return nil
}

func hashFile(p string) (string, int64, error) {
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

// SHA256 liefert den Hex-SHA-256 von b.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// checkRelPath lehnt alles ab, was aus dem Zielordner herausführen könnte.
func checkRelPath(p string) error {
	switch {
	case p == "" || strings.ContainsAny(p, "\\:\x00") || strings.HasPrefix(p, "/"):
		return fmt.Errorf("%w: unzulässiger Pfad %q", ErrIntegrity, p)
	case path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "/../"):
		return fmt.Errorf("%w: unzulässiger Pfad %q", ErrIntegrity, p)
	}
	for _, part := range strings.Split(p, "/") {
		// Reservierte Gerätenamen und Punkte am Ende verhalten sich unter
		// Windows anders als erwartet.
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		switch base {
		case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3":
			return fmt.Errorf("%w: reservierter Name in %q", ErrIntegrity, p)
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("%w: unzulässiger Name in %q", ErrIntegrity, p)
		}
	}
	return nil
}

// ExtractZip entpackt ein Laufzeitpaket nach dst (muss leer oder neu sein).
// Jeder Eintrag wird auf Pfadtricks geprüft; Links und Geräte sind verboten.
func ExtractZip(zipPath, dst string, maxTotal int64) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	var total int64
	for _, f := range zr.File {
		name := strings.TrimSuffix(f.Name, "/")
		if err := checkRelPath(name); err != nil {
			return err
		}
		mode := f.Mode()
		target := filepath.Join(dst, filepath.FromSlash(name))
		switch {
		case mode.IsDir():
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		case !mode.IsRegular():
			return fmt.Errorf("%w: %s ist keine normale Datei", ErrIntegrity, name)
		}
		total += int64(f.UncompressedSize64)
		if total > maxTotal {
			return fmt.Errorf("%w: Paket größer als %d Byte", ErrIntegrity, maxTotal)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := extractOne(f, target); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func extractOne(f *zip.File, target string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Mehr als angegeben wird nicht gelesen (Schutz vor Zip-Bomben).
	n, err := io.Copy(out, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != int64(f.UncompressedSize64) {
		err = fmt.Errorf("%w: Größe stimmt nicht", ErrIntegrity)
	}
	return err
}
