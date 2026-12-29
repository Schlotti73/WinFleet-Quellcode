package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

func TestServerUnsigned(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	write := func(n string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sha := strings.Repeat("ab", 32)
	agent, _ := json.Marshal(release.Agent{Kind: release.KindAgent, Version: "0.9.16", MinVersion: "0.9.0", File: release.AgentFile, Size: 1,
		SHA256: sha, ScriptsSHA256: sha, Runtime: release.RuntimeRef{Version: "1.0.0", ZipSHA256: sha, ManifestSHA256: sha}, Created: time.Now()})

	// Server-Manifeste signiert nur der Herausgeber, Unbekanntes bleibt liegen.
	write("server-0.9.16.json", []byte(`{}`))
	write("notiz.json", []byte(`{}`))
	write("agent-0.9.16.json", agent)
	todo, err := serverUnsigned(dir, pub)
	if err != nil || len(todo) != 1 || todo[0].name != "agent-0.9.16.json" {
		t.Fatalf("%+v %v", todo, err)
	}
	// Gültig signiert: nichts zu tun.
	write("agent-0.9.16.json.sig", release.EncodeSignature(release.Sign(priv, agent)))
	if todo, err := serverUnsigned(dir, pub); err != nil || len(todo) != 0 {
		t.Fatalf("schon signiert: %+v %v", todo, err)
	}
	// Kaputtes Manifest: Fehler vor der Passwortabfrage.
	write("agent-0.9.17.json", []byte(`{"kind":"agent","extra":1}`))
	if _, err := serverUnsigned(dir, pub); err == nil {
		t.Fatal("kaputtes Manifest angenommen")
	}
}
