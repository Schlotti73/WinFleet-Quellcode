package main

import (
	"os"
	"path/filepath"

	"github.com/Schlotti73/WinFleet/internal/about"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// Dateien für das öffentliche Repository WinFleet-Releases liegen in repo/
// (README.md, Kurzanleitung.md, LICENSE.txt, E29, E32). In jedes Paket kommt
// die Lizenz mit den Hinweisen zur Nutzung davor.

func writeLicense(out string) error {
	return os.WriteFile(filepath.Join(out, release.LicenseFile), []byte(about.LicenseText()), 0o644)
}
