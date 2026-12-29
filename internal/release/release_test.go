package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func agentManifest() Agent {
	return Agent{Kind: KindAgent, Version: "0.8.1", MinVersion: "0.7.0", File: AgentFile, Size: 1234, SHA256: sha, ScriptsSHA256: sha,
		Runtime: RuntimeRef{Version: "1.0.1", ZipSHA256: sha, ManifestSHA256: sha}, Created: time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)}
}

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func envelope(t *testing.T, priv ed25519.PrivateKey, v any) Envelope {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{Payload: b, Signature: Sign(priv, b)}
}

func TestOpenAgent(t *testing.T) {
	pub, priv := keys(t)
	e := envelope(t, priv, agentManifest())
	a, err := OpenAgent(pub, e, "0.8.1")
	if err != nil || a.Runtime.Version != "1.0.1" {
		t.Fatalf("gültiges Manifest: %+v %v", a, err)
	}
	if _, err := OpenAgent(pub, e, "0.8.2"); !errors.Is(err, ErrManifest) {
		t.Errorf("andere Version angefordert: %v", err)
	}

	otherPub, otherPriv := keys(t)
	if _, err := OpenAgent(otherPub, e, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("fremder Schlüssel: %v", err)
	}
	if _, err := OpenAgent(pub, envelope(t, otherPriv, agentManifest()), ""); !errors.Is(err, ErrSignature) {
		t.Errorf("mit fremdem Schlüssel signiert: %v", err)
	}

	// Ein einziges geändertes Byte macht die Signatur ungültig, auch wenn das
	// JSON gleich bedeutend bleibt.
	changed := Envelope{Payload: []byte(strings.Replace(string(e.Payload), `"0.7.0"`, `"0.1.0"`, 1)), Signature: e.Signature}
	if _, err := OpenAgent(pub, changed, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("geänderter Inhalt: %v", err)
	}
	ws := Envelope{Payload: append(append([]byte{}, e.Payload...), ' '), Signature: e.Signature}
	if _, err := OpenAgent(pub, ws, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("angehängtes Leerzeichen: %v", err)
	}
	if _, err := OpenAgent(pub, Envelope{Payload: e.Payload}, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("ohne Signatur: %v", err)
	}
	// Eine Signatur ohne Kontext (direkt über die Bytes) zählt nicht.
	raw := Envelope{Payload: e.Payload, Signature: ed25519.Sign(priv, e.Payload)}
	if _, err := OpenAgent(pub, raw, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("Signatur ohne Kontext: %v", err)
	}
}

func TestOpenAgentRejectsInvalidButSigned(t *testing.T) {
	pub, priv := keys(t)
	for name, mod := range map[string]func(*Agent){
		"falsche Art":         func(a *Agent) { a.Kind = KindRuntime },
		"Mindestversion hoch": func(a *Agent) { a.MinVersion = "0.8.1" },
		"Dateiname":           func(a *Agent) { a.File = `..\evil.exe` },
		"Größe 0":             func(a *Agent) { a.Size = 0 },
		"zu groß":             func(a *Agent) { a.Size = MaxAgentSize + 1 },
		"Prüfsumme groß":      func(a *Agent) { a.SHA256 = strings.ToUpper(sha) },
		"Version":             func(a *Agent) { a.Version = "0.8.1-beta" },
		"Laufzeitversion":     func(a *Agent) { a.Runtime.Version = "latest" },
		"Notiz":               func(a *Agent) { a.Notes = "a\nb" },
	} {
		a := agentManifest()
		mod(&a)
		if _, err := OpenAgent(pub, envelope(t, priv, a), ""); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Unbekannte Felder werden abgelehnt.
	b := []byte(`{"kind":"agent","url":"http://evil"}`)
	if _, err := OpenAgent(pub, Envelope{Payload: b, Signature: Sign(priv, b)}, ""); !errors.Is(err, ErrManifest) {
		t.Errorf("unbekanntes Feld: %v", err)
	}
}

func TestOpenRuntime(t *testing.T) {
	pub, priv := keys(t)
	r := Runtime{Kind: KindRuntime, Version: "1.0.1", File: RuntimeFile("1.0.1"), Size: 10, SHA256: sha, ManifestSHA256: sha,
		PwshVersion: "7.6.10", ModuleVersion: "1.29.380", Created: time.Now()}
	got, err := OpenRuntime(pub, envelope(t, priv, r), "1.0.1")
	if err != nil || got.Ref() != (RuntimeRef{Version: "1.0.1", ZipSHA256: sha, ManifestSHA256: sha}) {
		t.Fatalf("%+v %v", got, err)
	}
	// Ein Agent-Manifest ist kein Laufzeitpaket, auch wenn es gültig signiert ist.
	if _, err := OpenRuntime(pub, envelope(t, priv, agentManifest()), ""); !errors.Is(err, ErrManifest) {
		t.Errorf("Agent-Manifest als Laufzeitpaket: %v", err)
	}
	r.File = "winfleet-runtime-1.0.2.zip"
	if _, err := OpenRuntime(pub, envelope(t, priv, r), ""); !errors.Is(err, ErrManifest) {
		t.Errorf("Dateiname passt nicht zur Version: %v", err)
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.8.0", "0.8.0", 0}, {"0.8.0", "0.8.1", -1}, {"0.10.0", "0.9.9", 1}, {"1.0.0", "0.99.99", 1},
		{"x", "0.0.1", -1}, {"0.0.1", "", 1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, erwartet %d", c.a, c.b, got, c.want)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	pub, priv := keys(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "k.key")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPEMKey(p)
	if err != nil || !got.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatalf("Schlüssel laden: %v", err)
	}
	sig := Sign(got, []byte("x"))
	back, err := DecodeSignature(EncodeSignature(sig))
	if err != nil || string(back) != string(sig) {
		t.Errorf("Signaturdatei: %v", err)
	}
	if _, err := ParsePublicKey("abc"); err == nil {
		t.Error("kurzer Schlüssel angenommen")
	}
}

func setupManifest() Setup {
	a := agentManifest()
	return Setup{Kind: KindSetup, Version: a.Version, File: SetupFile(a.Version), Size: 120 << 20, SHA256: sha,
		AgentSHA256: a.SHA256, RuntimeVersion: a.Runtime.Version, RuntimeSHA256: a.Runtime.ZipSHA256, Created: a.Created}
}

func TestOpenSetup(t *testing.T) {
	pub, priv := keys(t)
	s, err := OpenSetup(pub, envelope(t, priv, setupManifest()), "0.8.1")
	if err != nil || s.File != "winfleet-agent-0.8.1.msi" {
		t.Fatalf("gültiges Manifest: %+v %v", s, err)
	}
	if err := s.Matches(agentManifest()); err != nil {
		t.Errorf("passt nicht zum Release: %v", err)
	}
	if _, err := OpenSetup(pub, envelope(t, priv, setupManifest()), "0.8.2"); !errors.Is(err, ErrManifest) {
		t.Errorf("andere Version angefordert: %v", err)
	}
	_, otherPriv := keys(t)
	if _, err := OpenSetup(pub, envelope(t, otherPriv, setupManifest()), ""); !errors.Is(err, ErrSignature) {
		t.Errorf("fremder Schlüssel: %v", err)
	}
	for name, mod := range map[string]func(*Setup){
		"Dateiname mit Pfad": func(s *Setup) { s.File = `..\winfleet-agent-0.8.1.msi` },
		"anderer Dateiname":  func(s *Setup) { s.File = "winfleet-agent.msi" },
		"zu groß":            func(s *Setup) { s.Size = MaxSetupSize + 1 },
		"Prüfsumme":          func(s *Setup) { s.SHA256 = strings.ToUpper(sha) },
		"Laufzeit-Version":   func(s *Setup) { s.RuntimeVersion = "1.0" },
		"ohne Zeitpunkt":     func(s *Setup) { s.Created = time.Time{} },
	} {
		m := setupManifest()
		mod(&m)
		if _, err := OpenSetup(pub, envelope(t, priv, m), ""); !errors.Is(err, ErrManifest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mod := range map[string]func(*Agent){
		"andere Agent-Datei":    func(a *Agent) { a.SHA256 = strings.Repeat("1", 64) },
		"anderes Laufzeitpaket": func(a *Agent) { a.Runtime.ZipSHA256 = strings.Repeat("2", 64) },
		"andere Version":        func(a *Agent) { a.Version = "0.8.2" },
	} {
		a := agentManifest()
		mod(&a)
		if err := setupManifest().Matches(a); err == nil {
			t.Errorf("%s: passt angeblich", name)
		}
	}
}

// Manifeste einer Art lassen sich nicht als andere Art lesen, obwohl alle
// mit demselben Schlüssel signiert sind. Ein Agent nimmt also nie ein
// Setup-Manifest als Update an.
func TestKindsNotInterchangeable(t *testing.T) {
	pub, priv := keys(t)
	setup := envelope(t, priv, setupManifest())
	agent := envelope(t, priv, agentManifest())
	if _, err := OpenAgent(pub, setup, ""); !errors.Is(err, ErrManifest) {
		t.Errorf("Setup als Agent: %v", err)
	}
	if _, err := OpenRuntime(pub, setup, ""); !errors.Is(err, ErrManifest) {
		t.Errorf("Setup als Laufzeitpaket: %v", err)
	}
	if _, err := OpenSetup(pub, agent, ""); !errors.Is(err, ErrManifest) {
		t.Errorf("Agent als Setup: %v", err)
	}
}
