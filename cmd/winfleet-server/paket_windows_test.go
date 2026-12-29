package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Ein Menü aus dem entpackten Setup-Ordner ist nicht die Datei des Dienstes,
// auch wenn sie gleich heißt; eine andere Schreibweise desselben Pfads schon.
func TestSameBinary(t *testing.T) {
	dir := t.TempDir()
	svc := filepath.Join(dir, "Programme", "winfleet-server.exe")
	other := filepath.Join(dir, "Setup", "winfleet-server.exe")
	for _, p := range []string{svc, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !sameBinary(svc, strings.ToUpper(svc)) {
		t.Error("andere Schreibweise desselben Pfads gilt als fremd")
	}
	if sameBinary(svc, other) {
		t.Error("Datei aus dem Setup-Ordner gilt als die des Dienstes")
	}
	if sameBinary(svc, filepath.Join(dir, "fehlt.exe")) {
		t.Error("fehlende Datei gilt als die des Dienstes")
	}
}

// Nach einem Update entsteht der Eintrag im Startmenü nur, wenn er fehlt;
// ein vorhandener bleibt unberührt.
func TestEnsureShortcut(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "Über's Menü")
	exe := filepath.Join(dir, "Programm Dateien", "winfleet-server.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(dir, "WinFleet-Verwaltung.lnk")
	if created, err := ensureShortcut(ctx, lnk, exe); err != nil || !created {
		t.Fatalf("angelegt %v, Fehler %v", created, err)
	}
	read := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('" + strings.ReplaceAll(lnk, "'", "''") + "');" +
		"if ($s.TargetPath -eq '" + strings.ReplaceAll(exe, "'", "''") + "' -and $s.Arguments -eq 'menu') {'passt'} else {$s.TargetPath + ' ' + $s.Arguments}"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", read).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "passt" {
		t.Fatalf("Verknüpfung: %s %v", out, err)
	}
	if err := os.WriteFile(lnk, []byte("eigener Eintrag"), 0o600); err != nil {
		t.Fatal(err)
	}
	if created, err := ensureShortcut(ctx, lnk, exe); err != nil || created {
		t.Fatalf("vorhandener Eintrag: angelegt %v, Fehler %v", created, err)
	}
	if b, _ := os.ReadFile(lnk); string(b) != "eigener Eintrag" {
		t.Fatal("vorhandener Eintrag überschrieben")
	}
}
