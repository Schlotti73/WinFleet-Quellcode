package release

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Weitere Arten von Manifesten (E29).
const (
	// KindServer beschreibt die Server-Programme einer Version.
	KindServer = "server"
	// KindChannel ist eine Kanaldatei (aktuell.json, vorschau.json): Sie
	// nennt das neueste Paket eines Kanals.
	KindChannel = "channel"
)

// Kanäle und ihre Dateien.
const (
	ChannelStable  = "stabil"
	ChannelPreview = "vorschau"
)

// Feste Dateinamen der Server-Programme.
const (
	ServerFileWindows = "winfleet-server.exe"
	ServerFileLinux   = "winfleet-server-linux-amd64"
	MaxServerSize     = 128 << 20
	// MaxPackageSize begrenzt ein Paket (Laufzeitpaket, MSI mit
	// Laufzeitpaket, Agent und zwei Server).
	MaxPackageSize = MaxRuntimeSize + MaxSetupSize + MaxAgentSize + 2*MaxServerSize
	// RestoreFile liest die Datensicherung ohne Server (S14). Sie gehört
	// nicht ins Paket: Server bis 0.9.18 lehnen ein Paket mit unbekannten
	// Dateien ab und könnten sich dann nie mehr aktualisieren. publish legt
	// sie daneben.
	RestoreFile = "winfleet-restore.exe"
	// NoticesFile sind die Lizenzen der mitgelieferten Teile (E32).
	NoticesFile = "DRITTANBIETER.txt"
	// LicenseFile ist die Lizenz von WinFleet selbst (E32, H5).
	LicenseFile = "LICENSE.txt"
)

// ChannelFile ist der Dateiname der Kanaldatei.
func ChannelFile(channel string) string {
	if channel == ChannelStable {
		return "aktuell.json"
	}
	return "vorschau.json"
}

// RestoreAsset ist der Name von RestoreFile neben dem Paket einer Version.
func RestoreAsset(version string) string { return "winfleet-restore-" + version + ".exe" }

// PackageFile ist der Dateiname des Pakets einer Version.
func PackageFile(version string) string { return "winfleet-" + version + ".zip" }

// FileRef nennt eine Datei mit Größe und Prüfsumme.
type FileRef struct {
	File   string `json:"file"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func (f FileRef) validate(name string, max int64) error {
	switch {
	case f.File != name:
		return fmt.Errorf("Datei %q statt %s", clip(f.File), name)
	case f.Size <= 0 || f.Size > max:
		return errors.New("Größe außerhalb der Grenzen")
	case !reSHA.MatchString(f.SHA256):
		return errors.New("Prüfsumme ungültig")
	}
	return nil
}

// Server ist das Manifest der Server-Programme einer Version. Ein Server
// tauscht sich nur gegen eine Datei, die hier mit Größe und SHA-256 steht.
type Server struct {
	Kind    string    `json:"kind"`
	Version string    `json:"version"`
	Windows FileRef   `json:"windows"`
	Linux   FileRef   `json:"linux"`
	Created time.Time `json:"created"`
	Notes   string    `json:"notes,omitempty"`
}

// Validate prüft Form und Grenzen.
func (s Server) Validate() error {
	switch {
	case s.Kind != KindServer:
		return fmt.Errorf("%w: kind %q statt server", ErrManifest, clip(s.Kind))
	case !protocol.ValidVersion(s.Version):
		return fmt.Errorf("%w: Version ungültig", ErrManifest)
	case s.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	case len(s.Notes) > maxNotes || !printable(s.Notes):
		return fmt.Errorf("%w: Notiz zu lang oder mit Steuerzeichen", ErrManifest)
	}
	if err := s.Windows.validate(ServerFileWindows, MaxServerSize); err != nil {
		return fmt.Errorf("%w: windows: %v", ErrManifest, err)
	}
	if err := s.Linux.validate(ServerFileLinux, MaxServerSize); err != nil {
		return fmt.Errorf("%w: linux: %v", ErrManifest, err)
	}
	return nil
}

// OpenServer prüft die Signatur und liest danach das Manifest.
func OpenServer(pub ed25519.PublicKey, e Envelope, want string) (Server, error) {
	var s Server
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

// MaxChannelNotes begrenzt die Hinweise für Anwender in einer Kanaldatei.
const MaxChannelNotes = 2000

// Channel ist eine Kanaldatei (E29). Sie nennt das neueste Paket eines
// Kanals mit Adresse, Größe und SHA-256. Der Server prüft sie, bevor er
// irgendetwas herunterlädt, und nimmt nie eine Version an, die nicht neuer
// ist als die installierte.
type Channel struct {
	Kind    string    `json:"kind"`
	Channel string    `json:"channel"`
	Version string    `json:"version"`
	File    string    `json:"file"`
	URL     string    `json:"url"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Created time.Time `json:"created"`
	Notes   string    `json:"notes,omitempty"`
}

// Validate prüft Form und Grenzen.
func (c Channel) Validate() error {
	switch {
	case c.Kind != KindChannel:
		return fmt.Errorf("%w: kind %q statt channel", ErrManifest, clip(c.Kind))
	case c.Channel != ChannelStable && c.Channel != ChannelPreview:
		return fmt.Errorf("%w: Kanal %q unbekannt", ErrManifest, clip(c.Channel))
	case !protocol.ValidVersion(c.Version):
		return fmt.Errorf("%w: Version ungültig", ErrManifest)
	case c.File != PackageFile(c.Version):
		return fmt.Errorf("%w: Datei %q statt %s", ErrManifest, clip(c.File), PackageFile(c.Version))
	case !validURL(c.URL):
		return fmt.Errorf("%w: Adresse ungültig", ErrManifest)
	case c.Size <= 0 || c.Size > MaxPackageSize:
		return fmt.Errorf("%w: Größe außerhalb der Grenzen", ErrManifest)
	case !reSHA.MatchString(c.SHA256):
		return fmt.Errorf("%w: Prüfsumme ungültig", ErrManifest)
	case c.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	case len(c.Notes) > MaxChannelNotes || !printableLines(c.Notes):
		return fmt.Errorf("%w: Hinweise zu lang oder mit Steuerzeichen", ErrManifest)
	}
	return nil
}

func validURL(u string) bool {
	if len(u) > 500 || strings.ContainsAny(u, " \t\r\n\"'<>\\") {
		return false
	}
	return strings.HasPrefix(u, "https://") && len(u) > len("https://x/")
}

// printableLines erlaubt Zeilenumbrüche, sonst wie printable.
func printableLines(s string) bool {
	for _, l := range strings.Split(s, "\n") {
		if !printable(l) {
			return false
		}
	}
	return true
}

// OpenChannel prüft die Signatur und liest danach die Kanaldatei. want ist
// der erwartete Kanal; eine Vorschau darf nie als stabil gelten.
func OpenChannel(pub ed25519.PublicKey, e Envelope, want string) (Channel, error) {
	var c Channel
	if err := Verify(pub, e); err != nil {
		return c, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(e.Payload), &c); err != nil {
		return c, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	if want != "" && c.Channel != want {
		return c, fmt.Errorf("%w: Kanal %s statt %s", ErrManifest, c.Channel, want)
	}
	return c, nil
}

// packageName meldet, ob name in ein Paket gehört: Manifeste mit
// Signaturen, die Dateien der Releases, Schlüsselwechsel und Lizenzen.
func packageName(name string) bool {
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) || strings.HasPrefix(name, ".") {
		return false
	}
	switch {
	case name == AgentFile, name == ServerFileWindows, name == ServerFileLinux, name == NoticesFile, name == LicenseFile, name == "SHA256SUMS.txt":
		return true
	case strings.HasPrefix(name, "winfleet-runtime-") && strings.HasSuffix(name, ".zip"),
		strings.HasPrefix(name, "winfleet-agent-") && strings.HasSuffix(name, ".msi"):
		return true
	case strings.HasSuffix(name, ".info.json"):
		return false
	case strings.HasSuffix(name, ".json"), strings.HasSuffix(name, ".json.sig"):
		k, _, _ := strings.Cut(name, "-")
		return k == KindAgent || k == KindRuntime || k == KindSetup || k == KindServer || k == KindKeyChange
	}
	return false
}

// PackageNames liefert die Dateien eines Release-Ordners, die ins Paket
// gehören, sortiert.
func PackageNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && packageName(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// ExtractPackage entpackt ein Paket flach nach dst (muss leer sein). Nur
// bekannte Dateinamen ohne Ordner, keine doppelten, mit Größengrenze. Die
// Signaturen prüft danach der Import.
func ExtractPackage(zipPath, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("Paket unlesbar: %w", err)
	}
	defer zr.Close()
	seen := map[string]bool{}
	var total uint64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !packageName(f.Name) || seen[strings.ToLower(f.Name)] {
			return fmt.Errorf("Paket enthält unerwartete Datei %q", clip(f.Name))
		}
		seen[strings.ToLower(f.Name)] = true
		total += f.UncompressedSize64
		if total > MaxPackageSize {
			return errors.New("Paket zu groß")
		}
		if err := extractOne(f, filepath.Join(dst, f.Name)); err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		return errors.New("Paket ist leer")
	}
	return nil
}

func extractOne(f *zip.File, path string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && uint64(n) != f.UncompressedSize64 {
		err = fmt.Errorf("%s: Größe weicht ab", f.Name)
	}
	return err
}

// FileSHA256 liefert SHA-256 und Größe einer Datei.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// CheckFile vergleicht eine Datei mit Größe und Prüfsumme.
func CheckFile(path string, size int64, sum string) error {
	got, n, err := FileSHA256(path)
	if err != nil {
		return err
	}
	if n != size || got != sum {
		return fmt.Errorf("%s weicht vom Manifest ab", filepath.Base(path))
	}
	return nil
}
