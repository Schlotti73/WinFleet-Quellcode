//go:build !windows

// Package datadir schützt den Datenordner des Servers (siehe
// datadir_windows.go). Unter Linux und in Docker genügt Modus 0700 auf dem
// Ordner selbst: Ohne Ausführungsrecht kommt niemand an die Dateien darin.
package datadir

import (
	"errors"
	"fmt"
	"os"
)

// ErrInsecure heißt: Der Ordner ließ sich nicht schützen.
var ErrInsecure = errors.New("Datenordner nicht geschützt")

// Protect legt dir mit Modus 0700 an oder setzt ihn, wenn ein vorhandener
// Ordner anderen Zugriff gibt.
func Protect(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s ist kein Ordner", ErrInsecure, dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%w: Modus von %s setzen: %v", ErrInsecure, dir, err)
		}
	}
	return nil
}
