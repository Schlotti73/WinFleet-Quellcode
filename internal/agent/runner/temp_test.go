package runner

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestClearDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "temCCD5.tmp"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(dir, "nsA1B2.tmp", "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "nsA1B2.tmp", "sub", "setup.dll"), []byte("x"), 0o600)
	// Ein Ordner außerhalb, auf den nichts zeigen darf, was gelöscht wird.
	outside := t.TempDir()
	keep := filepath.Join(outside, "bleibt.txt")
	os.WriteFile(keep, []byte("x"), 0o600)

	removed, failed := clearDir(dir)
	slices.Sort(removed)
	if !slices.Equal(removed, []string{"nsA1B2.tmp", "temCCD5.tmp"}) || failed != nil {
		t.Fatalf("gelöscht %v, Fehler %v", removed, failed)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("übrig: %v", left)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("Ordner selbst weg: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("Datei außerhalb gelöscht: %v", err)
	}
	// Fehlender Ordner ist kein Fehler.
	if r, f := clearDir(filepath.Join(dir, "gibt-es-nicht")); r != nil || f != nil {
		t.Errorf("fehlender Ordner: %v %v", r, f)
	}
}

// Ein Link im Temp-Ordner wird entfernt, sein Ziel bleibt.
func TestClearDirLinkTargetStays(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	keep := filepath.Join(outside, "bleibt.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skipf("kein symbolischer Link möglich (Rechte): %v", err)
	}
	if removed, failed := clearDir(dir); len(removed) != 1 || failed != nil {
		t.Fatalf("gelöscht %v, Fehler %v", removed, failed)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("Ziel des Links gelöscht: %v", err)
	}
}

func TestClearTempLogs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.tmp"), []byte("x"), 0o600)
	var buf bytes.Buffer
	r := &Runner{TempDir: dir, Log: slog.New(slog.NewTextHandler(&buf, nil))}
	r.clearTemp()
	if !strings.Contains(buf.String(), "Temp-Ordner vor dem Lauf geleert") || !strings.Contains(buf.String(), "a.tmp") {
		t.Errorf("Log: %s", buf.String())
	}
	buf.Reset()
	r.clearTemp() // leer: nichts zu melden
	if buf.Len() != 0 {
		t.Errorf("Log bei leerem Ordner: %s", buf.String())
	}
}

func TestTryReserve(t *testing.T) {
	r := &Runner{}
	x, err := r.TryReserve()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.TryReserve(); !errors.Is(err, ErrBusy) {
		t.Fatalf("zweite Reservierung: %v", err)
	}
	x.Release()
	x.Release()
	y, err := r.TryReserve()
	if err != nil {
		t.Fatal(err)
	}
	y.Release()
}
