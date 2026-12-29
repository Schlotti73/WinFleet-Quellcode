package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// Alle Module in Agent und Server haben einen Lizenztext.
func TestNotices(t *testing.T) {
	wd, _ := os.Getwd()
	if err := os.Chdir(filepath.Join(wd, "..", "..")); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	out := t.TempDir()
	if err := writeNotices(out, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, release.NoticesFile))
	for _, want := range []string{"Go (Standardbibliothek", "golang.org/x/crypto", "modernc.org/sqlite", "rsc.io/qr"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s fehlt", want)
		}
	}
	if z, _ := filepath.Glob("dist/runtime/winfleet-runtime-*.zip"); len(z) > 0 {
		if err := writeNotices(out, z[len(z)-1]); err != nil {
			t.Errorf("mit Laufzeitpaket: %v", err)
		}
	}
}

func TestLicense(t *testing.T) {
	out := t.TempDir()
	if err := writeLicense(out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, release.LicenseFile))
	if err != nil || !strings.Contains(string(b), "Hinweise zur Nutzung") || !strings.Contains(string(b), "EUROPÄISCHE UNION v. 1.2") {
		t.Fatalf("Lizenz: %v", err)
	}
}
