package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/ca"
)

// testWfbak sichert einen Server mit den Namen names und liefert Datei und
// Fingerabdruck der CA.
func testWfbak(t *testing.T, pass []byte, names []string) (file, fingerprint string) {
	t.Helper()
	data := t.TempDir()
	c, err := ca.LoadOrCreate(filepath.Join(data, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ServerCert(names, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadOrCreateKey(filepath.Join(data, auth.KeyFile)); err != nil {
		t.Fatal(err)
	}
	st, err := createStore(data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	file = filepath.Join(t.TempDir(), "alt.wfbak")
	if _, _, err := writeWfbak(t.Context(), data, st, file, pass); err != nil {
		t.Fatal(err)
	}
	return file, c.Fingerprint()
}

func TestOpenBackup(t *testing.T) {
	good := []byte("richtige Passphrase")
	file, _ := testWfbak(t, good, []string{"WinFleet.firma.lan", "192.168.10.5", "srv01"})
	run := func(in, answers string, tries ...string) ([]byte, []string, string, error) {
		var out bytes.Buffer
		c := &console.IO{In: bufio.NewReader(strings.NewReader(answers)), Out: &out}
		pass, old, err := openBackup(c, in, func() ([]byte, error) {
			if len(tries) == 0 {
				return nil, io.EOF
			}
			p := tries[0]
			tries = tries[1:]
			if p == "" {
				return nil, errors.New("Passphrase zu kurz")
			}
			return []byte(p), nil
		})
		return pass, old, out.String(), err
	}

	// Zu kurz, falsch, dann richtig.
	pass, old, out, err := run(file, "ja\nja\n", "", "falsche Passphrase", string(good))
	if err != nil || !bytes.Equal(pass, good) {
		t.Fatalf("%q %v", pass, err)
	}
	if want := []string{"winfleet.firma.lan", "srv01"}; !slices.Equal(old, want) {
		t.Errorf("Namen %v, erwartet %v", old, want)
	}
	if !strings.Contains(out, "zu kurz") || !strings.Contains(out, "Passphrase falsch") {
		t.Errorf("Meldungen: %s", out)
	}
	// Aufgeben.
	if _, _, _, err := run(file, "nein\n", "falsche Passphrase"); !errors.Is(err, console.ErrAbort) {
		t.Errorf("aufgegeben: %v", err)
	}
	// Datei fehlt oder ist keine Sicherung: nicht nach der Passphrase fragen lassen.
	other := filepath.Join(t.TempDir(), "x.wfbak")
	if err := os.WriteFile(other, []byte("keine Sicherung"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{other, filepath.Join(t.TempDir(), "fehlt.wfbak")} {
		if _, _, _, err := run(in, "ja\n", string(good)); err == nil || errors.Is(err, console.ErrAbort) {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestNamesAfterMove(t *testing.T) {
	got := namesAfterMove([]string{"winfleet.firma.lan", "srv01"}, "SRV02", []string{"192.168.10.6"})
	if want := "winfleet.firma.lan,srv01,srv02,192.168.10.6"; strings.Join(got, ",") != want {
		t.Errorf("%v", got)
	}
	// Derselbe Rechnername: nicht doppelt.
	if got := namesAfterMove([]string{"srv01"}, "SRV01", nil); strings.Join(got, ",") != "srv01" {
		t.Errorf("%v", got)
	}
	if got := oldServerNames([]byte("kein PEM")); got != nil {
		t.Errorf("%v", got)
	}
}

func TestHostOnly(t *testing.T) {
	for n, want := range map[string]bool{
		"vEthernet (Default Switch)":         true,
		"vEthernet (WSL (Hyper-V firewall))": true,
		"vEthernet (WSL)":                    true,
		"vEthernet (nat)":                    true,
		"vEthernet (Extern)":                 false,
		"vEthernet (LAN)":                    false,
		"Ethernet":                           false,
	} {
		if hostOnly(n) != want {
			t.Errorf("%s: %v", n, !want)
		}
	}
}

func TestRestoreData(t *testing.T) {
	good := []byte("richtige Passphrase")
	file, fp := testWfbak(t, good, []string{"srv01"})

	// Ein Ordner mit Inhalt bleibt, wie er ist.
	full := t.TempDir()
	keep := filepath.Join(full, "winfleet.db")
	if err := os.WriteFile(keep, []byte("wichtig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreData(full, file, good); err == nil || !strings.Contains(err.Error(), "nicht leer") {
		t.Errorf("voller Ordner: %v", err)
	}
	if b, _ := os.ReadFile(keep); string(b) != "wichtig" {
		t.Fatal("vorhandene Daten verändert")
	}

	// Falsche Passphrase: Der Ordner entsteht nicht.
	data := filepath.Join(t.TempDir(), "data")
	if err := restoreData(data, file, []byte("falsche Passphrase")); err == nil {
		t.Error("falsche Passphrase angenommen")
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Error("Ordner blieb nach dem Fehler")
	}

	if err := restoreData(data, file, good); err != nil {
		t.Fatal(err)
	}
	c, err := loadCA(data)
	if err != nil || c.Fingerprint() != fp {
		t.Errorf("CA: %v", err)
	}
	if err := savePassphrase(data, good); err != nil {
		t.Fatal(err)
	}
	if b, err := backupPassphrase(data, "", false); err != nil || !bytes.Equal(b, good) {
		t.Errorf("gespeicherte Passphrase: %q %v", b, err)
	}
}
