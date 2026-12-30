package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var pass = []byte("richtig langes Passwort")

func roundTrip(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := Encrypt(&buf, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decryptAll(enc, p []byte) ([]byte, error) {
	r, err := Decrypt(bytes.NewReader(enc), p)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestCryptRoundTrip(t *testing.T) {
	// Größen um die Blockgrenze herum, dazu leer und mehrere Blöcke.
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 17} {
		plain := make([]byte, n)
		rand.Read(plain)
		got, err := decryptAll(roundTrip(t, plain), pass)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d Byte: %v", n, err)
		}
	}
}

func TestCryptRejects(t *testing.T) {
	plain := make([]byte, 2*chunkSize+100)
	rand.Read(plain)
	enc := roundTrip(t, plain)
	block := chunkSize + tagSize

	if _, err := decryptAll(enc, []byte("falsches Passwort!!")); !errors.Is(err, ErrDecrypt) {
		t.Errorf("falsche Passphrase: %v", err)
	}
	flipped := bytes.Clone(enc)
	flipped[headerLen+block+5] ^= 1
	if _, err := decryptAll(flipped, pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("verändertes Byte: %v", err)
	}
	// An einer Blockgrenze abgeschnitten: ohne Kennung des letzten Blocks.
	if _, err := decryptAll(enc[:headerLen+2*block], pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("an Blockgrenze abgeschnitten: %v", err)
	}
	if _, err := decryptAll(enc[:len(enc)-1], pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("ein Byte abgeschnitten: %v", err)
	}
	// Vertauschte Blöcke.
	swapped := bytes.Clone(enc)
	copy(swapped[headerLen:], enc[headerLen+block:headerLen+2*block])
	copy(swapped[headerLen+block:], enc[headerLen:headerLen+block])
	if _, err := decryptAll(swapped, pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("vertauschte Blöcke: %v", err)
	}
	// Ein geänderter Kopf (weniger Argon2-Durchläufe) ändert den Schlüssel
	// und die zusätzlichen Daten.
	hdr := bytes.Clone(enc)
	hdr[len(magic)+3] = 3
	if _, err := decryptAll(hdr, pass); !errors.Is(err, ErrDecrypt) {
		t.Errorf("veränderter Kopf: %v", err)
	}
	huge := bytes.Clone(enc)
	copy(huge[len(magic)+4:], []byte{0xff, 0xff, 0xff, 0xff})
	if _, err := Decrypt(bytes.NewReader(huge), pass); err == nil || errors.Is(err, ErrDecrypt) {
		t.Errorf("unzulässiger Speicherbedarf angenommen: %v", err)
	}
	if _, err := Decrypt(strings.NewReader("PK\x03\x04 kein Backup, aber lang genug für einen Kopf"), pass); err == nil {
		t.Error("fremde Datei angenommen")
	}
	if _, err := Encrypt(io.Discard, []byte("kurz")); err == nil {
		t.Error("kurze Passphrase angenommen")
	}
}

// fakeData legt einen Datenordner an, wie ihn der Server hinterlässt.
func fakeData(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	files := map[string]string{
		"winfleet.db": "laufende Datenbank", "winfleet.db-wal": "wal", "totp.key": "totp",
		"ca/ca.pem": "cert", "ca/ca.key": "key", "ca/server.pem": "scert", "ca/server.key": "skey",
		"releases/agent/0.9.0/manifest.json": "m", "releases/agent/0.9.0/winfleet-agent.exe": "exe",
		"releases/.tmp-123/halb": "x", "winfleet.db.v11-20261218T000000Z.bak": "alt", "backup.pass": "geheim",
	}
	for n, c := range files {
		p := filepath.Join(d, filepath.FromSlash(n))
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func snap(_ context.Context, dst string) error { return os.WriteFile(dst, []byte("konsistente Kopie"), 0o600) }

func TestCreateRestore(t *testing.T) {
	src := fakeData(t)
	var enc bytes.Buffer
	w, err := Encrypt(&enc, pass)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Create(context.Background(), src, snap, "0.9.1", w)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	want := []string{"ca/ca.key", "ca/ca.pem", "ca/server.key", "ca/server.pem", "releases/agent/0.9.0/manifest.json",
		"releases/agent/0.9.0/winfleet-agent.exe", "totp.key", "winfleet.db"}
	if strings.Join(m.Files, ",") != strings.Join(want, ",") {
		t.Errorf("Dateien: %v", m.Files)
	}
	// Die temporäre Kopie ist wieder weg.
	if left, _ := filepath.Glob(filepath.Join(src, ".backup-*")); len(left) > 0 {
		t.Errorf("übrig: %v", left)
	}

	dst := t.TempDir()
	r, err := Decrypt(bytes.NewReader(enc.Bytes()), pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(r, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "winfleet.db")); string(b) != "konsistente Kopie" {
		t.Errorf("Datenbank: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "ca", "ca.key")); string(b) != "key" {
		t.Errorf("CA-Schlüssel: %q", b)
	}
	for _, n := range []string{"backup.pass", "winfleet.db-wal", "releases/.tmp-123"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(n))); err == nil {
			t.Errorf("%s gehört nicht in die Sicherung", n)
		}
	}

	// Nur das Serverzertifikat, ohne etwas zu schreiben.
	r, _ = Decrypt(bytes.NewReader(enc.Bytes()), pass)
	if b, err := ServerCert(r); err != nil || string(b) != "scert" {
		t.Errorf("ServerCert: %q %v", b, err)
	}
	r, _ = Decrypt(bytes.NewReader(enc.Bytes()), []byte("eine andere Passphrase"))
	if _, err := ServerCert(r); !errors.Is(err, ErrDecrypt) {
		t.Errorf("ServerCert mit falscher Passphrase: %v", err)
	}

	// Nicht in einen Ordner mit Inhalt.
	r, _ = Decrypt(bytes.NewReader(enc.Bytes()), pass)
	if _, err := Restore(r, dst); err == nil {
		t.Error("in einen vollen Ordner wiederhergestellt")
	}
	// Abgeschnittene Sicherung: Fehler, nicht stilles Ende.
	r, _ = Decrypt(bytes.NewReader(enc.Bytes()[:enc.Len()-20]), pass)
	if _, err := Restore(r, t.TempDir()); !errors.Is(err, ErrDecrypt) {
		t.Errorf("abgeschnitten: %v", err)
	}
}

func TestCreateNeedsCA(t *testing.T) {
	src := fakeData(t)
	os.Remove(filepath.Join(src, "ca", "ca.key"))
	if _, err := Create(context.Background(), src, snap, "x", io.Discard); err == nil {
		t.Error("Sicherung ohne CA-Schlüssel erstellt")
	}
}

func TestRestoreRejectsForeignEntries(t *testing.T) {
	for _, name := range []string{"../evil", "releases/../../evil", "releases/a/../b", "C:/evil", "releases\\x", "releases/.tmp/x", "/etc/passwd", "autostart.exe"} {
		if allowed(name) {
			t.Errorf("%q zugelassen", name)
		}
	}
	// Ein Archiv, das eine Datei unter falschem Namen nachschiebt.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	man := `{"format":1,"files":["winfleet.db","ca/ca.pem","ca/ca.key","totp.key"]}`
	tw.WriteHeader(&tar.Header{Name: manifestName, Size: int64(len(man)), Mode: 0o600, Typeflag: tar.TypeReg})
	tw.Write([]byte(man))
	tw.WriteHeader(&tar.Header{Name: "../evil", Size: 1, Mode: 0o600, Typeflag: tar.TypeReg})
	tw.Write([]byte("x"))
	tw.Close()
	dst := t.TempDir()
	if _, err := Restore(&buf, dst); err == nil {
		t.Error("fremder Eintrag angenommen")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dst), "evil")); err == nil {
		t.Error("Datei außerhalb des Ziels geschrieben")
	}
}
