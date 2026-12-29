package runner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Scripts sind die entpackten Skripte eines Agent-Stands. Maßstab ist die in
// die Agent-Datei eingebettete Fassung, nicht der Inhalt der Platte.
type Scripts struct {
	Dir      string
	manifest Manifest
}

// manifestFromFS berechnet das Manifest der eingebetteten Skripte.
func manifestFromFS(fsys fs.FS) (Manifest, map[string][]byte, error) {
	m := Manifest{Version: "scripts", Files: map[string]FileEntry{}}
	content := map[string][]byte{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if err := checkRelPath(p); err != nil {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		m.Files[p] = FileEntry{Size: int64(len(b)), SHA256: SHA256(b)}
		content[p] = b
		return nil
	})
	return m, content, err
}

// ScriptsSHA256 ist der Fingerabdruck der eingebetteten Skripte (SHA-256
// über die sortierte Liste aus Prüfsumme und Pfad). Er steht im
// Agent-Manifest, der Ordnername ist sein Anfang.
func ScriptsSHA256(fsys fs.FS) (string, error) {
	m, _, err := manifestFromFS(fsys)
	if err != nil {
		return "", err
	}
	return m.digest(), nil
}

// fingerprint fasst ein Manifest in einem kurzen Hash zusammen; er benennt
// den Ordner, damit jeder Agent-Stand seinen eigenen hat.
func (m Manifest) fingerprint() string { return m.digest()[:16] }

func (m Manifest) digest() string {
	keys := make([]string, 0, len(m.Files))
	for k := range m.Files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", m.Files[k].SHA256, k)
	}
	return SHA256([]byte(b.String()))
}

// PrepareScripts entpackt die eingebetteten Skripte nach base\<hash>, falls
// sie dort fehlen oder abweichen, und gibt sie geprüft zurück.
func PrepareScripts(fsys fs.FS, base string, dirs DirMaker) (*Scripts, error) {
	m, content, err := manifestFromFS(fsys)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(base, m.fingerprint())
	s := &Scripts{Dir: dir, manifest: m}
	if s.Verify() == nil {
		return s, nil
	}
	if err := dirs.EnsureDir(base); err != nil {
		return nil, err
	}
	tmp := dir + ".neu"
	if err := os.RemoveAll(tmp); err != nil {
		return nil, err
	}
	for p, b := range content {
		target := filepath.Join(tmp, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, b, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return nil, err
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	return s, nil
}

// Verify prüft die entpackten Skripte gegen die eingebettete Fassung.
func (s *Scripts) Verify() error { return s.manifest.Verify(s.Dir) }

// Path liefert den absoluten Pfad eines Skripts, nur für bekannte Namen.
func (s *Scripts) Path(name string) (string, error) {
	if _, ok := s.manifest.Files[name]; !ok || !strings.HasSuffix(name, ".ps1") {
		return "", fmt.Errorf("%w: unbekanntes Skript %q", ErrIntegrity, name)
	}
	return filepath.Join(s.Dir, filepath.FromSlash(name)), nil
}
