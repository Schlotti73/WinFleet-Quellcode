package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

func TestReuseRuntime(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	root := t.TempDir()
	rt := func(created time.Time) release.Runtime {
		return release.Runtime{Kind: release.KindRuntime, Version: "1.1.0", File: release.RuntimeFile("1.1.0"), Size: 10,
			SHA256: strings.Repeat("a", 64), ManifestSHA256: strings.Repeat("b", 64), Created: created}
	}
	put := func(dir string, r release.Runtime, key ed25519.PrivateKey) []byte {
		t.Helper()
		d := filepath.Join(root, dir)
		os.MkdirAll(d, 0o755)
		b, err := release.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(d, release.ManifestFile(release.KindRuntime, r.Version))
		os.WriteFile(name, b, 0o644)
		if key != nil {
			os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(key, b)), 0o644)
		}
		return b
	}
	old := time.Date(2026, 12, 18, 8, 55, 0, 0, time.UTC)
	orig := put("0.9.0", rt(old), priv)
	put("0.9.1", rt(old.Add(24*time.Hour)), priv)  // neu signiert, jünger
	put("0.9.2", rt(old.Add(-time.Hour)), nil)     // ohne Signatur
	put("0.9.3", rt(old.Add(-2*time.Hour)), other) // fremder Schlüssel
	changed := rt(old.Add(-3 * time.Hour))
	changed.SHA256 = strings.Repeat("c", 64)
	put("0.9.4", changed, priv) // anderes Paket

	out := filepath.Join(root, "0.9.5")
	os.MkdirAll(out, 0o755)
	from, err := reuseRuntime([]string{root}, out, rt(time.Now()), pub)
	if err != nil || filepath.Base(from) != "0.9.0" {
		t.Fatalf("übernommen aus %q, %v", from, err)
	}
	name := filepath.Join(out, release.ManifestFile(release.KindRuntime, "1.1.0"))
	got, _ := os.ReadFile(name)
	if !bytes.Equal(got, orig) {
		t.Errorf("Manifest weicht vom Original ab:\n%s", got)
	}
	b, _ := os.ReadFile(name + ".sig")
	sig, err := release.DecodeSignature(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.OpenRuntime(pub, release.Envelope{Payload: got, Signature: sig}, "1.1.0"); err != nil {
		t.Errorf("übernommene Signatur: %v", err)
	}

	// Anderes Paket: nichts übernehmen.
	out2 := filepath.Join(root, "0.9.6")
	os.MkdirAll(out2, 0o755)
	want := rt(time.Now())
	want.SHA256 = strings.Repeat("d", 64)
	if from, err := reuseRuntime([]string{root}, out2, want, pub); err != nil || from != "" {
		t.Errorf("anderes Paket: %q, %v", from, err)
	}
	// Ohne Schlüssel im Werkzeug: nichts übernehmen.
	if from, err := reuseRuntime([]string{root}, out2, rt(time.Now()), nil); err != nil || from != "" {
		t.Errorf("ohne Schlüssel: %q, %v", from, err)
	}
}
