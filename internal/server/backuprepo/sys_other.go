//go:build !windows

package backuprepo

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Unter Linux gibt es keine Attribute „versteckt“ und „System“; der Punkt
// am Anfang des Namens versteckt die Datei schon.
func setHidden(string) error  { return nil }
func clearAttrs(string) error { return nil }
func isHidden(string) bool    { return true }

func existingDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for {
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			return abs, nil
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", fmt.Errorf("kein vorhandener Ordner für %s", path)
		}
		abs = parent
	}
}

// VolumeID liefert die Gerätenummer des Dateisystems von path.
func VolumeID(path string) (string, error) {
	dir, err := existingDir(path)
	if err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("dev:%d", st.Dev), nil
}

// DiskSpace liefert freien und gesamten Platz des Dateisystems von path.
func DiskSpace(path string) (free, total uint64, err error) {
	dir, err := existingDir(path)
	if err != nil {
		return 0, 0, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize), nil
}

// volumePath gibt es nur unter Windows: Auf einem Linux-Server läuft kein
// Agent, der dessen Ordner sichern könnte.
func volumePath(string) (string, string, error) {
	return "", "", fmt.Errorf("keine Volume-GUID unter Linux")
}
