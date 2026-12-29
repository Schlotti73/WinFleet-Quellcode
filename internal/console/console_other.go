//go:build !windows

package console

import (
	"errors"
	"os"
)

// IsAdmin meldet, ob der Prozess als root läuft.
func IsAdmin() bool { return os.Geteuid() == 0 }

// Elevate gibt es nur unter Windows.
func Elevate([]string) error { return errors.New("erhöhte Rechte bitte mit sudo") }

// RemovableDrives gibt es nur unter Windows.
func RemovableDrives() []string { return nil }

// StartedByDoubleClick gibt es nur unter Windows.
func StartedByDoubleClick() bool { return false }
