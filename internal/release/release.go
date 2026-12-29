// Package release beschreibt die signierten Manifeste für Agent-Releases,
// Laufzeitpakete und Setups (E7). Agent, Server und tools/release nutzen
// denselben Code. Agents lesen nur Agent- und Laufzeit-Manifeste; das
// Setup-Manifest prüft der Server, bevor er ein MSI zum Download anbietet.
//
// Ein Manifest ist JSON und wird mit dem Offline-Schlüssel (Ed25519)
// signiert. Die Signatur deckt die genauen Bytes des Manifests ab, nicht eine
// neu erzeugte Fassung. Geprüft wird die Signatur vor jeder anderen
// Auswertung: Erst danach wird das JSON überhaupt gelesen.
package release

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Arten von Manifesten.
const (
	KindAgent   = "agent"
	KindRuntime = "runtime"
	KindSetup   = "setup"
)

// Feste Dateinamen und Grenzen.
const (
	AgentFile        = "winfleet-agent.exe"
	MaxAgentSize     = 64 << 20
	MaxRuntimeSize   = 512 << 20
	MaxSetupSize     = MaxAgentSize + MaxRuntimeSize + 64<<20
	MaxManifestBytes = 16 << 10
	maxNotes         = 500
)

// RuntimeFile ist der Dateiname eines Laufzeitpakets.
func RuntimeFile(version string) string { return "winfleet-runtime-" + version + ".zip" }

// SetupFile ist der Dateiname des MSI einer Agent-Version.
func SetupFile(version string) string { return "winfleet-agent-" + version + ".msi" }

// ManifestFile ist der Dateiname eines Manifests im Release-Ordner, die
// Signatur liegt daneben mit der Endung .sig.
func ManifestFile(kind, version string) string { return kind + "-" + version + ".json" }

// sigContext trennt Release-Signaturen von allem anderen, was mit demselben
// Schlüssel je signiert werden könnte.
// Der alte Name aus der Zeit als winupd bleibt bewusst (.docs/Umbenennung-WinFleet.md,
// Abschnitt 2).
// Agents prüfen Releases gegen genau diesen Kontext.
var sigContext = []byte("winupd-release-v1\x00")

// Fehler der Prüfung. Aufrufer unterscheiden mit errors.Is.
var (
	ErrSignature = errors.New("Signatur ungültig")
	ErrManifest  = errors.New("Manifest ungültig")
)

var reSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RuntimeRef nennt das Laufzeitpaket eines Agent-Releases (Kopplung).
type RuntimeRef struct {
	Version        string `json:"version"`
	ZipSHA256      string `json:"zip_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

func (r RuntimeRef) validate() error {
	if !protocol.ValidVersion(r.Version) {
		return errors.New("runtime.version: ungültig")
	}
	if !reSHA.MatchString(r.ZipSHA256) || !reSHA.MatchString(r.ManifestSHA256) {
		return errors.New("runtime: Prüfsummen ungültig")
	}
	return nil
}

// Agent ist das Manifest eines Agent-Releases.
type Agent struct {
	Kind string `json:"kind"`
	// Version des neuen Agents. Ein Agent nimmt nur strikt höhere an.
	Version string `json:"version"`
	// MinVersion: Nur Agents ab dieser Version dürfen auf dieses Release
	// wechseln.
	MinVersion string `json:"min_version"`
	File       string `json:"file"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	// ScriptsSHA256 ist der Fingerabdruck der eingebetteten Skripte; der
	// Agent vergleicht ihn vor dem Wechsel mit dem, was die neue Datei meldet.
	ScriptsSHA256 string     `json:"scripts_sha256"`
	Runtime       RuntimeRef `json:"runtime"`
	Created       time.Time  `json:"created"`
	Notes         string     `json:"notes,omitempty"`
}

// Validate prüft Form und Grenzen.
func (a Agent) Validate() error {
	switch {
	case a.Kind != KindAgent:
		return fmt.Errorf("%w: kind %q statt agent", ErrManifest, clip(a.Kind))
	case !protocol.ValidVersion(a.Version) || !protocol.ValidVersion(a.MinVersion):
		return fmt.Errorf("%w: Version ungültig", ErrManifest)
	case Compare(a.MinVersion, a.Version) >= 0:
		return fmt.Errorf("%w: Mindestversion muss kleiner sein als die Version", ErrManifest)
	case a.File != AgentFile:
		return fmt.Errorf("%w: Datei %q statt %s", ErrManifest, clip(a.File), AgentFile)
	case a.Size <= 0 || a.Size > MaxAgentSize:
		return fmt.Errorf("%w: Größe außerhalb der Grenzen", ErrManifest)
	case !reSHA.MatchString(a.SHA256) || !reSHA.MatchString(a.ScriptsSHA256):
		return fmt.Errorf("%w: Prüfsumme ungültig", ErrManifest)
	case a.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	case len(a.Notes) > maxNotes || !printable(a.Notes):
		return fmt.Errorf("%w: Notiz zu lang oder mit Steuerzeichen", ErrManifest)
	}
	if err := a.Runtime.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrManifest, err)
	}
	return nil
}

// Runtime ist das Manifest eines Laufzeitpakets.
type Runtime struct {
	Kind           string    `json:"kind"`
	Version        string    `json:"version"`
	File           string    `json:"file"`
	Size           int64     `json:"size"`
	SHA256         string    `json:"sha256"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	PwshVersion    string    `json:"pwsh_version,omitempty"`
	ModuleVersion  string    `json:"module_version,omitempty"`
	Created        time.Time `json:"created"`
}

// Validate prüft Form und Grenzen.
func (r Runtime) Validate() error {
	switch {
	case r.Kind != KindRuntime:
		return fmt.Errorf("%w: kind %q statt runtime", ErrManifest, clip(r.Kind))
	case !protocol.ValidVersion(r.Version):
		return fmt.Errorf("%w: Version ungültig", ErrManifest)
	case r.File != RuntimeFile(r.Version):
		return fmt.Errorf("%w: Datei %q statt %s", ErrManifest, clip(r.File), RuntimeFile(r.Version))
	case r.Size <= 0 || r.Size > MaxRuntimeSize:
		return fmt.Errorf("%w: Größe außerhalb der Grenzen", ErrManifest)
	case !reSHA.MatchString(r.SHA256) || !reSHA.MatchString(r.ManifestSHA256):
		return fmt.Errorf("%w: Prüfsumme ungültig", ErrManifest)
	case r.PwshVersion != "" && !validDotted(r.PwshVersion), r.ModuleVersion != "" && !validDotted(r.ModuleVersion):
		return fmt.Errorf("%w: Komponentenversion ungültig", ErrManifest)
	case r.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	}
	return nil
}

// Ref ist der Verweis, den ein Agent-Release auf dieses Paket enthalten muss.
func (r Runtime) Ref() RuntimeRef {
	return RuntimeRef{Version: r.Version, ZipSHA256: r.SHA256, ManifestSHA256: r.ManifestSHA256}
}

// Setup ist das Manifest eines MSI. Es ist bewusst ein eigenes Manifest und
// kein Feld im Agent-Manifest: Agents lesen Manifeste streng, ein neues Feld
// bräche jedes Update von älteren Agents aus. Es bindet das MSI an das
// Agent-Release gleicher Version (Agent-Datei und Laufzeitpaket darin).
type Setup struct {
	Kind string `json:"kind"`
	// Version ist die Version des Agents im MSI.
	Version        string    `json:"version"`
	File           string    `json:"file"`
	Size           int64     `json:"size"`
	SHA256         string    `json:"sha256"`
	AgentSHA256    string    `json:"agent_sha256"`
	RuntimeVersion string    `json:"runtime_version"`
	RuntimeSHA256  string    `json:"runtime_sha256"`
	Created        time.Time `json:"created"`
}

// Validate prüft Form und Grenzen.
func (s Setup) Validate() error {
	switch {
	case s.Kind != KindSetup:
		return fmt.Errorf("%w: kind %q statt setup", ErrManifest, clip(s.Kind))
	case !protocol.ValidVersion(s.Version) || !protocol.ValidVersion(s.RuntimeVersion):
		return fmt.Errorf("%w: Version ungültig", ErrManifest)
	case s.File != SetupFile(s.Version):
		return fmt.Errorf("%w: Datei %q statt %s", ErrManifest, clip(s.File), SetupFile(s.Version))
	case s.Size <= 0 || s.Size > MaxSetupSize:
		return fmt.Errorf("%w: Größe außerhalb der Grenzen", ErrManifest)
	case !reSHA.MatchString(s.SHA256) || !reSHA.MatchString(s.AgentSHA256) || !reSHA.MatchString(s.RuntimeSHA256):
		return fmt.Errorf("%w: Prüfsumme ungültig", ErrManifest)
	case s.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	}
	return nil
}

// Matches prüft, ob das Setup Agent-Datei und Laufzeitpaket des Releases
// enthält.
func (s Setup) Matches(a Agent) error {
	switch {
	case s.Version != a.Version:
		return fmt.Errorf("Setup für %s statt %s", s.Version, a.Version)
	case s.AgentSHA256 != a.SHA256:
		return errors.New("Setup enthält eine andere Agent-Datei als das Release")
	case s.RuntimeVersion != a.Runtime.Version || s.RuntimeSHA256 != a.Runtime.ZipSHA256:
		return errors.New("Setup enthält ein anderes Laufzeitpaket als das Release")
	}
	return nil
}

// SelfCheck gibt `winfleet-agent selfcheck` als JSON aus. tools/release und
// der alte Agent vor dem Wechsel vergleichen es mit dem Manifest: Die Datei
// muss genau das enthalten, was das Manifest verspricht, und starten können.
type SelfCheck struct {
	Version       string     `json:"version"`
	Runtime       RuntimeRef `json:"runtime"`
	ScriptsSHA256 string     `json:"scripts_sha256"`
	TestBuild     bool       `json:"test_build"`
}

// Matches prüft den Selbsttest gegen das Manifest.
func (s SelfCheck) Matches(a Agent) error {
	switch {
	case s.Version != a.Version:
		return fmt.Errorf("Datei meldet Version %s statt %s", clip(s.Version), a.Version)
	case s.Runtime != a.Runtime:
		return fmt.Errorf("Datei nennt Laufzeitpaket %s (%s) statt %s (%s)", clip(s.Runtime.Version), clip(s.Runtime.ZipSHA256), a.Runtime.Version, a.Runtime.ZipSHA256)
	case s.ScriptsSHA256 != a.ScriptsSHA256:
		return errors.New("Datei enthält andere Skripte als das Manifest nennt")
	}
	return nil
}

// Envelope ist ein signiertes Manifest, wie es der Server ausliefert.
// Payload sind die genauen Bytes des Manifests.
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Sign signiert die Bytes eines Manifests.
func Sign(key ed25519.PrivateKey, payload []byte) []byte {
	return ed25519.Sign(key, signed(payload))
}

func signed(payload []byte) []byte {
	return append(append([]byte{}, sigContext...), payload...)
}

// Verify prüft nur die Signatur.
func Verify(pub ed25519.PublicKey, e Envelope) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: kein öffentlicher Schlüssel", ErrSignature)
	}
	if len(e.Payload) == 0 || len(e.Payload) > MaxManifestBytes || len(e.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: Form", ErrSignature)
	}
	if !ed25519.Verify(pub, signed(e.Payload), e.Signature) {
		return ErrSignature
	}
	return nil
}

// OpenAgent prüft die Signatur und liest danach das Manifest. want ist die
// angeforderte Version; ein Manifest für eine andere Version wird abgelehnt,
// damit der Server nicht unbemerkt ein anderes Release unterschiebt.
func OpenAgent(pub ed25519.PublicKey, e Envelope, want string) (Agent, error) {
	var a Agent
	if err := Verify(pub, e); err != nil {
		return a, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(e.Payload), &a); err != nil {
		return a, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if err := a.Validate(); err != nil {
		return a, err
	}
	if want != "" && a.Version != want {
		return a, fmt.Errorf("%w: Manifest für %s statt %s", ErrManifest, a.Version, want)
	}
	return a, nil
}

// OpenRuntime prüft die Signatur und liest danach das Manifest.
func OpenRuntime(pub ed25519.PublicKey, e Envelope, want string) (Runtime, error) {
	var r Runtime
	if err := Verify(pub, e); err != nil {
		return r, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(e.Payload), &r); err != nil {
		return r, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if err := r.Validate(); err != nil {
		return r, err
	}
	if want != "" && r.Version != want {
		return r, fmt.Errorf("%w: Manifest für %s statt %s", ErrManifest, r.Version, want)
	}
	return r, nil
}

// OpenSetup prüft die Signatur und liest danach das Manifest.
func OpenSetup(pub ed25519.PublicKey, e Envelope, want string) (Setup, error) {
	var s Setup
	if err := Verify(pub, e); err != nil {
		return s, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(e.Payload), &s); err != nil {
		return s, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if err := s.Validate(); err != nil {
		return s, err
	}
	if want != "" && s.Version != want {
		return s, fmt.Errorf("%w: Manifest für %s statt %s", ErrManifest, s.Version, want)
	}
	return s, nil
}

// Compare vergleicht zwei Versionen MAJOR.MINOR.PATCH: -1, 0 oder 1.
// Ungültige Versionen gelten als kleiner als jede gültige.
func Compare(a, b string) int {
	pa, okA := parse(a)
	pb, okB := parse(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	for i := range 3 {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	if !protocol.ValidVersion(v) {
		return out, false
	}
	for i, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// EncodeSignature und DecodeSignature lesen und schreiben .sig-Dateien
// (Base64, eine Zeile).
func EncodeSignature(sig []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

func DecodeSignature(b []byte) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: Signaturdatei unlesbar", ErrSignature)
	}
	return sig, nil
}

// ParsePublicKey liest einen öffentlichen Schlüssel als Hex.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("öffentlicher Schlüssel: 64 Hex-Zeichen erwartet")
	}
	return ed25519.PublicKey(b), nil
}

// LoadPEMKey liest den alten, unverschlüsselten Offline-Schlüssel (PEM,
// PKCS #8). Nur „protect“ nutzt ihn noch, um ihn in eine .wfkey umzustellen
// (E25); Signieren nimmt PEM nicht mehr an. Der Inhalt
// wird nie ausgegeben.
func LoadPEMKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("Schlüsseldatei: kein PEM-Block PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("Schlüsseldatei: PKCS #8 unlesbar")
	}
	sk, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("Schlüsseldatei: kein Ed25519-Schlüssel")
	}
	return sk, nil
}

// ZipManifest liest Version und SHA-256 des Prüfsummen-Manifests
// (manifest.json) aus einem Laufzeitpaket. Der Server prüft damit beim
// Import die Kopplung; die Dateien selbst prüft der Agent beim Entpacken.
func ZipManifest(path string) (version, manifestSHA256 string, err error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", "", err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != "manifest.json" {
			continue
		}
		if f.UncompressedSize64 > 64<<20 {
			return "", "", errors.New("manifest.json zu groß")
		}
		rc, err := f.Open()
		if err != nil {
			return "", "", err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		if err != nil {
			return "", "", err
		}
		var m struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return "", "", fmt.Errorf("manifest.json: %w", err)
		}
		sum := sha256.Sum256(b)
		return m.Version, hex.EncodeToString(sum[:]), nil
	}
	return "", "", errors.New("manifest.json fehlt im Laufzeitpaket")
}

// Marshal liefert ein Manifest als eingerücktes JSON mit Zeilenende. Diese
// Bytes werden signiert und unverändert verteilt.
func Marshal(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func validDotted(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for _, p := range strings.Split(v, ".") {
		if p == "" {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
