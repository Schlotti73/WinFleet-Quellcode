package secure

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func testPolicy(t *testing.T) Policy {
	p, err := ForCurrentUser()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEnsureAndCheck(t *testing.T) {
	p := testPolicy(t)
	dir := filepath.Join(t.TempDir(), "wus")
	// Vor EnsureDir erbt der Ordner aus dem Temp-Ordner.
	os.MkdirAll(dir, 0o700)
	if err := p.Check(dir, true); !errors.Is(err, ErrInsecure) {
		t.Fatalf("geerbte Rechte nicht erkannt: %v", err)
	}
	if err := p.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("x"), 0o600)
	if err := p.CheckTree(dir); err != nil {
		t.Fatalf("frisch angelegte Ablage gilt als unsicher: %v", err)
	}
}

func TestDetectsForeignWriter(t *testing.T) {
	p := testPolicy(t)
	dir := filepath.Join(t.TempDir(), "wus")
	if err := p.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "pwsh.exe")
	os.WriteFile(f, []byte("x"), 0o600)
	// Benutzer (BU) bekommen Schreibrechte auf eine Datei.
	addACE(t, f, "(A;;FW;;;BU)")
	if err := p.CheckTree(dir); !errors.Is(err, ErrInsecure) {
		t.Fatalf("Schreibrecht für Benutzer nicht erkannt: %v", err)
	}
	// Leserechte für Benutzer sind unkritisch.
	os.Remove(f)
	os.WriteFile(f, []byte("x"), 0o600)
	addACE(t, f, "(A;;FR;;;BU)")
	if err := p.CheckTree(dir); err != nil {
		t.Fatalf("Leserecht als Abweichung gemeldet: %v", err)
	}
}

func addACE(t *testing.T, path, ace string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String() + ace
	nsd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := nsd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDPAPI(t *testing.T) {
	plain := []byte("privater Schlüssel")
	sealed, err := Protect(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("Klartext im geschützten Blob")
	}
	got, err := Unprotect(sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%q %v", got, err)
	}
	sealed[len(sealed)-1] ^= 0xff
	if _, err := Unprotect(sealed); err == nil {
		t.Fatal("beschädigter Blob entschlüsselt")
	}
}

// ClaimDir legt geschützt an, nimmt einen eigenen Ordner wieder an und
// lehnt fremd vorbereitete Ordner und Verbindungen ab.
func TestClaimDir(t *testing.T) {
	p := testPolicy(t)
	base := t.TempDir()
	dir := filepath.Join(base, "ziel")
	for range 2 {
		if err := p.ClaimDir(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Check(dir, true); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(base, "vorbereitet")
	if err := os.Mkdir(loose, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := p.ClaimDir(loose); !errors.Is(err, ErrInsecure) {
		t.Errorf("Ordner mit geerbten Rechten angenommen: %v", err)
	}
	link := filepath.Join(base, "verbindung")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := p.ClaimDir(link); !errors.Is(err, ErrInsecure) {
		t.Errorf("Verbindung angenommen: %v", err)
	}
	file := filepath.Join(base, "datei")
	os.WriteFile(file, nil, 0o600)
	if err := p.ClaimDir(file); err == nil {
		t.Error("Datei angenommen")
	}
}

// AdoptFile lässt eine passende Datei stehen und entfernt eine mit fremden
// Schreibrechten, damit CheckTree die Läufe nicht anhält.
func TestAdoptFile(t *testing.T) {
	p := testPolicy(t)
	dir := filepath.Join(t.TempDir(), "wus")
	if err := p.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "restore-allow.json")
	os.WriteFile(f, []byte("{}"), 0o600)
	if err := p.AdoptFile(f); err != nil {
		t.Fatalf("passende Datei: %v", err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("Datei fehlt")
	}
	addACE(t, f, "(A;;FW;;;BU)")
	if err := p.AdoptFile(f); !errors.Is(err, ErrInsecure) {
		t.Fatalf("fremdes Schreibrecht: %v", err)
	}
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Datei nicht entfernt")
	}
	if err := p.CheckTree(dir); err != nil {
		t.Fatalf("Ablage danach: %v", err)
	}
}
