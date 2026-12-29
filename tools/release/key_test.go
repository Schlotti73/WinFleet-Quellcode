package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/release"
)

func stubPass(t *testing.T, answers ...string) *int {
	t.Helper()
	t.Setenv(testPassEnv, "") // Tests fragen immer über readPass
	calls := 0
	old := readPass
	readPass = func(string) ([]byte, error) {
		if calls >= len(answers) {
			return nil, errors.New("keine Eingabe mehr")
		}
		calls++
		return []byte(answers[calls-1]), nil
	}
	t.Cleanup(func() { readPass = old })
	return &calls
}

func TestProtectAndOpen(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "winfleet-release.key")
	der, _ := x509.MarshalPKCS8PrivateKey(sk)
	os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)

	pass := "ein gutes langes Passwort"
	stubPass(t, pass, pass)
	if err := protect(pemPath, "", hex.EncodeToString(pub), func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pemPath); !os.IsNotExist(err) {
		t.Error("PEM nicht gelöscht")
	}
	keyPath := filepath.Join(dir, "winfleet-release.wfkey")

	stubPass(t, pass)
	got, err := openKey(keyPath, pub, "Release-Schlüssel")
	if err != nil || !got.Equal(sk) {
		t.Fatalf("öffnen: %v", err)
	}

	// Falscher Schlüssel: Absage vor der Passworteingabe
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	calls := stubPass(t, pass)
	if _, err := openKey(keyPath, other, "Release-Schlüssel"); err == nil || *calls != 0 {
		t.Fatalf("falscher Schlüssel: %v, %d Passwortabfragen", err, *calls)
	}

	// Fremder PEM-Schlüssel wird nicht umgestellt
	_, sk2, _ := ed25519.GenerateKey(rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(sk2)
	p2 := filepath.Join(dir, "fremd.key")
	os.WriteFile(p2, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	stubPass(t, pass, pass)
	if err := protect(p2, "", hex.EncodeToString(pub), func(string) bool { return true }); err == nil || !strings.Contains(err.Error(), "passt") {
		t.Fatalf("fremder Schlüssel: %v", err)
	}

	// Passwort ändern
	stubPass(t, pass, "noch ein anderes Passwort", "noch ein anderes Passwort")
	if err := changePassword(keyPath); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(keyPath)
	if _, err := release.DecryptKey(b, []byte("noch ein anderes Passwort")); err != nil {
		t.Fatalf("neues Passwort: %v", err)
	}
}

func TestTestPassOnlyForTestKeysInTemp(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	inTemp := filepath.Join(os.TempDir(), "winfleet-test", "test.wfkey")
	t.Setenv(testPassEnv, "")
	if _, ok := testPass(inTemp, pub); ok {
		t.Fatal("ohne Umgebungsvariable angenommen")
	}
	t.Setenv(testPassEnv, "kurz")
	if _, ok := testPass(inTemp, pub); ok {
		t.Fatal("zu kurzes Passwort angenommen")
	}
	t.Setenv(testPassEnv, "ein langes Testpasswort")
	if p, ok := testPass(inTemp, pub); !ok || string(p) != "ein langes Testpasswort" {
		t.Fatal("Testschlüssel im Temp-Ordner abgelehnt")
	}
	wd, _ := os.Getwd()
	if _, ok := testPass(filepath.Join(wd, "test.wfkey"), pub); ok {
		t.Fatal("Schlüssel außerhalb des Temp-Ordners angenommen")
	}
	for _, f := range []func() (ed25519.PublicKey, error){trust.ReleaseKey, trust.ReserveKey} {
		k, err := f()
		if err != nil {
			continue
		}
		if _, ok := testPass(inTemp, k); ok {
			t.Fatal("eingebauter Schlüssel mit Passwort aus der Umgebung")
		}
	}
}
