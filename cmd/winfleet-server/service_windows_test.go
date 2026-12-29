package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Unterordner von C:\Program Files geben TrustedInstaller Vollzugriff,
// geerbt oder direkt; das darf install nicht ablehnen (Pilot-Einrichtung
// 2026-12-18).
func TestProgramPolicyAcceptsProgramFiles(t *testing.T) {
	p, err := programPolicy()
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{`C:\Program Files\Common Files`, `C:\Program Files\Windows Defender`} {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if err := p.Check(dir, false); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

// Im Temp-Ordner des Nutzers darf die Datei nicht liegen.
func TestCheckProgramRejectsUserFolder(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "winfleet-server.exe")
	os.WriteFile(exe, []byte("x"), 0o600)
	if err := checkProgram(exe); err == nil {
		t.Fatal("Datei im Nutzerordner angenommen")
	}
}
