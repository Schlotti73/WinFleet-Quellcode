package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRenameLegacyDB(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "winfleet.db")

	// Ohne alte Datei passiert nichts.
	if err := renameLegacyDB(dir, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("winfleet.db angelegt: %v", err)
	}

	// Alte Datei mit WAL wird übernommen, -shm fehlt.
	for name, body := range map[string]string{"winupd.db": "db", "winupd.db-wal": "wal"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := renameLegacyDB(dir, path); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"winfleet.db": "db", "winfleet.db-wal": "wal"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "winupd.db")); !os.IsNotExist(err) {
		t.Errorf("winupd.db noch da: %v", err)
	}

	// Gibt es winfleet.db schon, bleibt eine alte Datei unangetastet.
	legacy := filepath.Join(dir, "winupd.db")
	if err := os.WriteFile(legacy, []byte("alt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameLegacyDB(dir, path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "db" {
		t.Errorf("winfleet.db überschrieben: %q", b)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Errorf("winupd.db entfernt: %v", err)
	}
}
