package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// TestIncompleteFolder stellt nach, was bei 0.10.8 geschah: Der Ordner wurde
// kopiert, während das MSI noch entstand. Signiert wird dann nichts, und
// nach dem Passwort fragt das Werkzeug gar nicht erst.
func TestIncompleteFolder(t *testing.T) {
	const msi = "winfleet-agent-0.9.16.msi"
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	pass := "ein gutes langes Passwort"
	keyPath := filepath.Join(t.TempDir(), "k.wfkey")
	b, _ := release.EncryptKey(sk, []byte(pass))
	os.WriteFile(keyPath, b, 0o600)
	write := func(name string) func(string) {
		return func(dir string) { os.WriteFile(filepath.Join(dir, name), []byte("halb"), 0o644) }
	}
	remove := func(name string) func(string) {
		return func(dir string) { os.Remove(filepath.Join(dir, name)) }
	}
	for name, c := range map[string]struct {
		change func(dir string)
		want   string // leer: wird signiert
	}{
		"unverändert":              {func(string) {}, ""},
		"während des Baus kopiert": {func(d string) { write(msi)(d); remove(sumsFile)(d) }, sumsFile + " fehlt"},
		"MSI nicht in den Summen":  {write(msi), msi + " steht nicht in"},
		"MSI ohne Setup-Manifest":  {func(d string) { write(msi)(d); writeSums(d) }, msi + " ohne Setup-Manifest setup-0.9.16.json"},
		"Datei fehlt":              {remove(release.NoticesFile), release.NoticesFile + " fehlt"},
		"Datei abgeschnitten":      {write(release.LicenseFile), release.LicenseFile + " ist verändert"},
		"fremdes winfleet-restore": {write(release.RestoreFile), release.RestoreFile + " steht nicht in"},
		"Summen abgeschnitten":     {func(d string) { os.WriteFile(filepath.Join(d, sumsFile), []byte("abc"), 0o644) }, "beschädigt"},
		"Summen leer":              {func(d string) { os.WriteFile(filepath.Join(d, sumsFile), nil, 0o644) }, "leer"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := serverRelease(t, root, "0.9.16")
			c.change(dir)
			calls := stubPass(t, pass, pass)
			run := func() error {
				return publish(publishOpts{dir: dir, keyPath: keyPath, pubHex: hex.EncodeToString(pub), channel: release.ChannelPreview, outRoot: root,
					history: filepath.Join(root, "verlauf.json"), ask: func(string) bool { return true }, baseURL: "https://example.invalid/v%s/"})
			}
			err := run()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				// Nachbessern: Die Signaturen von eben stören nicht.
				if err := run(); err != nil {
					t.Fatalf("zweites Mal: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Fehler %v, erwartet %q", err, c.want)
			}
			if err := signCmd([]string{"-key", keyPath, "-pub", hex.EncodeToString(pub), "-yes", dir}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("sign: Fehler %v, erwartet %q", err, c.want)
			}
			if *calls != 0 {
				t.Errorf("%d Passworteingaben", *calls)
			}
			if sigs, _ := filepath.Glob(filepath.Join(dir, "*.sig")); len(sigs) > 0 {
				t.Errorf("signiert: %v", sigs)
			}
			if _, err := os.Stat(filepath.Join(root, release.PackageFile("0.9.16"))); err == nil {
				t.Error("Paket erstellt")
			}
		})
	}
}

// Ein Schlüsselwechsel kommt erst am Signier-Rechner in den Ordner, und ein
// neuer Schlüssel ersetzt die Signatur des Laufzeitpakets.
func TestCompleteIgnoresSignatures(t *testing.T) {
	dir := serverRelease(t, t.TempDir(), "0.9.16")
	sig := filepath.Join(dir, "runtime-1.1.0.json.sig")
	os.WriteFile(sig, []byte("alt"), 0o644)
	if err := writeSums(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(sig, []byte("neu"), 0o644)
	os.WriteFile(filepath.Join(dir, release.KeyChangeFile(1)), []byte("{}"), 0o644)
	os.WriteFile(filepath.Join(dir, release.KeyChangeFile(1)+".sig"), []byte("x"), 0o644)
	if err := checkComplete(dir); err != nil {
		t.Fatal(err)
	}
}
