package repo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardianKey(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	r, key, code, err := Init(root, t0)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := r.GuardianPublic()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := r.GuardianPrivate(code)
	if err != nil {
		t.Fatal(err)
	}
	if [32]byte(priv.PublicKey().Bytes()) != pub {
		t.Fatal("privater Teil passt nicht zum öffentlichen")
	}
	// Ohne Code gibt es keinen Weg: weder repo.key noch ein falscher Code.
	other := strings.Repeat("0", 32)
	if _, err := r.GuardianPrivate(other); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("falscher Code: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "keys", "guardian.json"))
	if strings.Contains(string(b), string(key[:])) {
		t.Fatal("Schlüssel im Klartext")
	}
	if _, err := r.AddGuardianKey(code); err == nil {
		t.Fatal("zweites Schlüsselpaar angelegt")
	}

	// Repository von vor I24: nachrüsten nur mit richtigem Code.
	if err := os.Remove(filepath.Join(root, "keys", "guardian.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GuardianPublic(); !errors.Is(err, ErrNoGuardianKey) {
		t.Fatalf("ohne Datei: %v", err)
	}
	if _, err := r.AddGuardianKey(other); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("Nachrüsten mit falschem Code: %v", err)
	}
	pub2, err := r.AddGuardianKey(code)
	if err != nil {
		t.Fatal(err)
	}
	if pub2 == pub {
		t.Fatal("altes Schlüsselpaar wiederverwendet")
	}
	if priv, err := r.GuardianPrivate(code); err != nil || [32]byte(priv.PublicKey().Bytes()) != pub2 {
		t.Fatalf("nachgerüstet: %v", err)
	}

	// Ausgetauschter öffentlicher Teil fällt auf.
	var f guardianFile
	if err := r.readJSON(guardianPath, &f); err != nil {
		t.Fatal(err)
	}
	f.Public[0] ^= 1
	if err := r.writeJSON(guardianPath, &f); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GuardianPrivate(code); err == nil {
		t.Fatal("veränderter öffentlicher Teil angenommen")
	}
}
