package datadir

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestProtect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	// Ein vorhandener Ordner mit Datei, beide mit geerbten Rechten.
	os.MkdirAll(filepath.Join(dir, "ca"), 0o700)
	os.WriteFile(filepath.Join(dir, "ca", "ca.key"), []byte("x"), 0o600)
	// Benutzer (BU) dürfen den Ordner lesen, vererbt an alles darunter.
	setDACL(t, dir, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)(A;OICI;FA;;;"+self(t)+")")
	if err := check(dir, allowed(t)); !errors.Is(err, ErrInsecure) {
		t.Fatalf("Leserecht für Benutzer nicht erkannt: %v", err)
	}
	if err := Protect(dir); err != nil {
		t.Fatal(err)
	}
	// Neue Dateien erben den Schutz.
	os.WriteFile(filepath.Join(dir, "winfleet.db"), []byte("x"), 0o600)
	if err := check(dir, allowed(t)); err != nil {
		t.Fatalf("nach Protect: %v", err)
	}
	if err := Protect(dir); err != nil {
		t.Fatalf("zweiter Start: %v", err)
	}
}

func TestProtectRejectsExplicitACE(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := Protect(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "totp.key")
	os.WriteFile(f, []byte("x"), 0o600)
	// Eine Datei mit eigener, geschützter DACL behält sie trotz Vererbung.
	setDACL(t, f, "D:P(A;;FR;;;BU)(A;;FA;;;"+self(t)+")")
	if err := Protect(dir); !errors.Is(err, ErrInsecure) {
		t.Fatalf("eigener Eintrag für Benutzer nicht erkannt: %v", err)
	}
}

func self(t *testing.T) string {
	s, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	return s.String()
}

func allowed(t *testing.T) []*windows.SID {
	s, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	return []*windows.SID{sid(windows.WinLocalSystemSid), sid(windows.WinBuiltinAdministratorsSid), s}
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if ctrl, _, _ := sd.Control(); ctrl&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// Das Repository wird nebenher geprüft: Packs entstehen, werden umbenannt und
// gelöscht, ohne dass Protect scheitert oder sie dabei stört.
func TestProtectWhileChanging(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "repo")
	if err := Protect(dir); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("fest-%d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			sub := filepath.Join(dir, fmt.Sprintf("ordner-%d", i%7))
			tmp, dst := filepath.Join(dir, "tmp"), filepath.Join(sub, "pack")
			if err := errors.Join(os.MkdirAll(sub, 0o700), os.WriteFile(tmp, []byte("x"), 0o600), os.Rename(tmp, dst), os.Remove(dst)); err != nil {
				done <- err
				return
			}
		}
	}()
	for range 30 {
		if err := Protect(dir); err != nil {
			t.Errorf("Protect: %v", err)
			break
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Errorf("Schreiben daneben: %v", err)
	}
	if err := check(filepath.Join(dir, "fehlt"), allowed(t)); err == nil {
		t.Error("fehlender Ordner gilt als geschützt")
	}
}
