// Package update prüft, lädt und prüft Pakete für das Update des Servers
// (E29, E30). Der Dienst fragt täglich und nach dem Start die Kanaldatei ab,
// lädt ein neueres Paket nach data\updates\ und prüft Hash und alle
// Signaturen, bevor er es anbietet. Installiert wird nur per Klick; den
// Tausch der Programmdatei macht ein Hilfsprozess (cmd/winfleet-server).
//
// Die Abfrage ist ein einfacher Download ohne Kennung des Servers, ohne Zahl
// der PCs und ohne Version im Aufruf.
package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/filelock"
)

// Schlüssel der Einstellungen (global in settings, gehen nicht an die PCs).
const (
	SettingEnabled = "update.enabled"
	SettingChannel = "update.channel"
	SettingSource  = "update.source"
)

// DefaultSource ist der Ort der Kanaldateien im Veröffentlichungs-Repository.
const DefaultSource = "https://raw.githubusercontent.com/Schlotti73/WinFleet-Releases/main/"

// Interval ist der Abstand der Prüfungen.
const Interval = 24 * time.Hour

// Config ist die Einstellung der Update-Prüfung.
type Config struct {
	Enabled bool
	Channel string
	// Source ist eine https-Adresse (Ordner mit den Kanaldateien) oder ein
	// lokaler Ordner bzw. eine Freigabe (\\server\freigabe) für Server ohne
	// Internet. Dort liegen auch die Pakete.
	Source string
}

// DefaultConfig: eingeschaltet, Veröffentlichungs-Repository, Kanal stabil;
// vor 1.0.0 gibt es nur die Vorschau (E29), ein solcher Server ist ein
// Pilot und nimmt sie als Vorgabe.
func DefaultConfig(running string) Config {
	c := Config{Enabled: true, Channel: release.ChannelStable, Source: DefaultSource}
	if release.Compare(running, "1.0.0") < 0 {
		c.Channel = release.ChannelPreview
	}
	return c
}

// ParseSettings liest die Einstellung aus Schlüssel und JSON-Wert; Unbekanntes
// und Ungültiges lässt die Vorgabe stehen.
func ParseSettings(values map[string]json.RawMessage, running string) Config {
	c := DefaultConfig(running)
	if v, ok := values[SettingEnabled]; ok {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			c.Enabled = b
		}
	}
	if v, ok := values[SettingChannel]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && (s == release.ChannelStable || s == release.ChannelPreview) {
			c.Channel = s
		}
	}
	if v, ok := values[SettingSource]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && ValidSource(s) == nil {
			c.Source = s
		}
	}
	return c
}

// IsSetting meldet, ob key eine Einstellung des Server-Updates ist.
func IsSetting(key string) bool {
	return key == SettingEnabled || key == SettingChannel || key == SettingSource
}

// ValidateSetting prüft einen Wert für die Kommandozeile (winfleet-server
// setting); das Webinterface prüft dasselbe in seinem Formular.
func ValidateSetting(key string, raw json.RawMessage) error {
	switch key {
	case SettingEnabled:
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("%s: true oder false", key)
		}
		return nil
	case SettingChannel:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || (s != release.ChannelStable && s != release.ChannelPreview) {
			return fmt.Errorf("%s: \"%s\" oder \"%s\"", key, release.ChannelStable, release.ChannelPreview)
		}
		return nil
	case SettingSource:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("%s: Text erwartet", key)
		}
		return ValidSource(s)
	}
	return fmt.Errorf("Schlüssel %q unbekannt", key)
}

// ValidSource prüft eine Quelle: https-Adresse oder absoluter Pfad.
func ValidSource(s string) error {
	switch {
	case s == "":
		return errors.New("Quelle fehlt")
	case len(s) > 300 || strings.ContainsAny(s, "\"<>|\r\n\t"):
		return errors.New("Quelle zu lang oder mit unerlaubten Zeichen")
	case strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil {
			return errors.New("Adresse ungültig")
		}
		return nil
	case strings.HasPrefix(s, "http://"):
		return errors.New("nur https-Adressen, die Signatur schützt den Inhalt, nicht aber die Abfrage")
	case filepath.IsAbs(s) || strings.HasPrefix(s, `\\`):
		return nil
	}
	return errors.New("https-Adresse oder absoluter Ordner nötig")
}

func (c Config) local() bool { return !strings.HasPrefix(c.Source, "https://") }

func (c Config) join(name string) string {
	if c.local() {
		return filepath.Join(c.Source, name)
	}
	return strings.TrimSuffix(c.Source, "/") + "/" + name
}

// Status ist der Stand der Prüfung, gespeichert in data\updates\status.json.
type Status struct {
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
	// Warning meldet etwa eine Kanaldatei, die älter ist als die zuletzt
	// gesehene (möglicher Versuch, ein Update zurückzuhalten).
	Warning string `json:"warning,omitempty"`
	// Seen ist das Datum der jüngsten angenommenen Kanaldatei je Kanal.
	Seen map[string]time.Time `json:"seen,omitempty"`
	// Available ist ein neueres, heruntergeladenes und geprüftes Paket.
	Available *release.Channel `json:"available,omitempty"`
	Contents  *Contents        `json:"contents,omitempty"`
	// Missing ist die Version eines gemeldeten Pakets, dessen Datei nicht
	// mehr da ist: Nach einem Update räumt der Server sie weg, nach einem
	// Rücksprung wäre das Paket aber wieder neuer. LoadStatus setzt es statt
	// Available, damit nichts angeboten wird, das sich nicht installieren lässt.
	Missing string `json:"-"`
}

// MissingUpdate ist die Version eines neueren Pakets als running, das erst
// eine neue Suche wieder lädt; sonst leer.
func (st Status) MissingUpdate(running string) string {
	if st.Missing != "" && release.Compare(st.Missing, running) > 0 {
		return st.Missing
	}
	return ""
}

// SearchDue meldet, ob der Dienst von selbst suchen soll: nach Interval, nach
// einem Fehler oder wenn ein neueres Paket fehlt.
func (st Status) SearchDue(running string, now time.Time) bool {
	return now.Sub(st.CheckedAt) >= Interval || st.Error != "" || st.MissingUpdate(running) != ""
}

// Contents beschreibt, was ein geprüftes Paket enthält.
type Contents struct {
	Version string `json:"version"`
	Server  bool   `json:"server"`
	Agent   string `json:"agent,omitempty"`
	Runtime string `json:"runtime,omitempty"`
	Setup   bool   `json:"setup"`
	// KeyChanges zählt Schlüsselwechsel im Paket.
	KeyChanges int `json:"key_changes,omitempty"`
}

// Dir ist der Ordner für Pakete und Stand.
func Dir(data string) string { return filepath.Join(data, "updates") }

func statusPath(data string) string { return filepath.Join(Dir(data), "status.json") }

// LoadStatus liest den Stand; ohne Datei ist er leer. Ein Paket, dessen Datei
// fehlt, steht in Missing statt in Available.
func LoadStatus(data string) (Status, error) {
	var st Status
	b, err := os.ReadFile(statusPath(data))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	if a := st.Available; a != nil {
		if _, err := os.Stat(PackagePath(data, *a)); errors.Is(err, os.ErrNotExist) {
			st.Missing, st.Available, st.Contents = a.Version, nil, nil
		}
	}
	return st, nil
}

// SaveStatus schreibt den Stand.
func SaveStatus(data string, st Status) error {
	if err := os.MkdirAll(Dir(data), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := statusPath(data) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return renameRetry(tmp, statusPath(data))
}

// Checker prüft auf Updates.
type Checker struct {
	Data    string
	Key     ed25519.PublicKey   // geltender Release-Schlüssel (nach Schlüsselwechseln)
	Former  []ed25519.PublicKey // Schlüssel vor dem geltenden, nur für Meldungen (ErrFormerKey)
	Reserve ed25519.PublicKey   // Notfallschlüssel, prüft Schlüsselwechsel im Paket
	Current string              // laufende Version
	Client  *http.Client
	Now     func() time.Time
	// Waiting ruft Check einmal, wenn schon eine andere Suche läuft und es
	// auf deren Ende wartet; darf nil sein.
	Waiting func()
}

// ErrFormerKey: Die Signatur gilt nur unter einem Schlüssel vor dem letzten
// Schlüsselwechsel, etwa bei einer alten Quelle oder einem alten Paket.
var ErrFormerKey = errors.New("mit einem früheren Release-Schlüssel signiert (vor dem Schlüsselwechsel), wird nicht mehr angenommen")

// former ersetzt einen Signaturfehler durch ErrFormerKey, wenn ok unter
// einem früheren Schlüssel gelingt. Angenommen wird dadurch nichts.
func (k *Checker) former(err error, ok func(ed25519.PublicKey) bool) error {
	if !errors.Is(err, release.ErrSignature) {
		return err
	}
	for _, f := range k.Former {
		if ok(f) {
			return ErrFormerKey
		}
	}
	return err
}

func (k *Checker) client() *http.Client {
	if k.Client != nil {
		return k.Client
	}
	// Proxy aus der Umgebung (HTTPS_PROXY); der Dienst läuft als SYSTEM.
	return &http.Client{Timeout: 30 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
}

func (k *Checker) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// searchPoll ist der Abstand, in dem Check auf das Ende einer anderen Suche schaut.
var searchPoll = 500 * time.Millisecond

// LockSearch nimmt die Sperre der Suche oder liefert sofort filelock.ErrHeld.
// Wer Pakete lädt oder löscht, hält sie.
func LockSearch(data string) (unlock func(), err error) {
	return filelock.Try(filepath.Join(Dir(data), "search.lock"))
}

// waitSearch wartet auf die Sperre der Suche, bis ctx endet.
func (k *Checker) waitSearch(ctx context.Context) (func(), error) {
	for first := true; ; first = false {
		unlock, err := LockSearch(k.Data)
		if !errors.Is(err, filelock.ErrHeld) {
			return unlock, err
		}
		if first && k.Waiting != nil {
			k.Waiting()
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("eine andere Update-Suche läuft noch: %w", ctx.Err())
		case <-time.After(searchPoll):
		}
	}
}

// Check fragt die Kanaldatei ab, lädt ein neueres Paket und prüft es. Der
// Stand wird immer gespeichert, auch bei einem Fehler. Dienst, Menü und
// Webinterface suchen nie gleichzeitig: Sie lüden sonst in dieselbe Datei
// (VM-Probe, 2026-12-30). Die zweite Suche wartet und findet das Paket vor.
func (k *Checker) Check(ctx context.Context, c Config) (Status, error) {
	unlock, err := k.waitSearch(ctx)
	if err != nil {
		st, _ := LoadStatus(k.Data)
		return st, err
	}
	defer unlock()
	st, _ := LoadStatus(k.Data)
	st.CheckedAt, st.Error, st.Warning, st.Missing = k.now().UTC(), "", "", ""
	err = k.check(ctx, c, &st)
	if err != nil {
		st.Error = err.Error()
	}
	if serr := SaveStatus(k.Data, st); err == nil {
		err = serr
	}
	return st, err
}

func (k *Checker) check(ctx context.Context, c Config, st *Status) error {
	if len(k.Key) == 0 {
		return errors.New("kein Release-Schlüssel im Server")
	}
	payload, err := k.fetchSmall(ctx, c, release.ChannelFile(c.Channel))
	if err != nil {
		return fmt.Errorf("Kanaldatei: %w", err)
	}
	sigb, err := k.fetchSmall(ctx, c, release.ChannelFile(c.Channel)+".sig")
	if err != nil {
		return fmt.Errorf("Signatur der Kanaldatei: %w", err)
	}
	sig, err := release.DecodeSignature(sigb)
	if err != nil {
		return err
	}
	env := release.Envelope{Payload: payload, Signature: sig}
	ch, err := release.OpenChannel(k.Key, env, c.Channel)
	if err != nil {
		err = k.former(err, func(f ed25519.PublicKey) bool { _, e := release.OpenChannel(f, env, c.Channel); return e == nil })
		return fmt.Errorf("Kanaldatei: %w", err)
	}
	if st.Seen == nil {
		st.Seen = map[string]time.Time{}
	}
	if last := st.Seen[c.Channel]; ch.Created.Before(last) {
		layout := "2006-01-02 15:04"
		if ch.Created.Truncate(time.Minute).Equal(last.Truncate(time.Minute)) {
			layout = "2006-01-02 15:04:05" // sonst stünde zweimal dieselbe Zeit da
		}
		st.Warning = fmt.Sprintf("Die Kanaldatei „%s“ ist älter als die zuletzt gesehene (%s statt %s). Möglicherweise hält jemand ein Update zurück.",
			c.Channel, ch.Created.Local().Format(layout), last.Local().Format(layout))
	} else {
		st.Seen[c.Channel] = ch.Created
	}
	if release.Compare(ch.Version, k.Current) <= 0 {
		// Nichts Neueres; ein zuvor gemeldetes Paket ist damit erledigt.
		if st.Available != nil && release.Compare(st.Available.Version, k.Current) <= 0 {
			st.Available, st.Contents = nil, nil
		}
		return nil
	}
	if st.Available != nil && st.Available.Version == ch.Version && st.Available.SHA256 == ch.SHA256 {
		if _, err := os.Stat(PackagePath(k.Data, ch)); err == nil {
			return nil
		}
	}
	if err := k.download(ctx, c, ch); err != nil {
		return err
	}
	cont, err := k.Verify(PackagePath(k.Data, ch), ch)
	if err != nil {
		os.Remove(PackagePath(k.Data, ch))
		return fmt.Errorf("Paket %s: %w", ch.Version, err)
	}
	st.Available, st.Contents = &ch, &cont
	return nil
}

// PackagePath ist der Ort eines heruntergeladenen Pakets.
func PackagePath(data string, ch release.Channel) string { return filepath.Join(Dir(data), ch.File) }

func (k *Checker) fetchSmall(ctx context.Context, c Config, name string) ([]byte, error) {
	if c.local() {
		f, err := os.Open(c.join(name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readLimited(f, release.MaxManifestBytes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.join(name), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "WinFleet")
	resp, err := k.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s antwortet %d", c.join(name), resp.StatusCode)
	}
	return readLimited(resp.Body, release.MaxManifestBytes)
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("Datei zu groß")
	}
	return b, nil
}

// download lädt das Paket nach data\updates\ und prüft Größe und SHA-256.
// Aus einem lokalen Ordner kommt es aus demselben Ordner wie die
// Kanaldatei, sonst von der Adresse in der signierten Kanaldatei.
func (k *Checker) download(ctx context.Context, c Config, ch release.Channel) error {
	if err := os.MkdirAll(Dir(k.Data), 0o700); err != nil {
		return err
	}
	dst := PackagePath(k.Data, ch)
	part := dst + ".part"
	out, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	var src io.ReadCloser
	if c.local() {
		src, err = os.Open(c.join(ch.File))
	} else {
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, ch.URL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "WinFleet")
			var resp *http.Response
			resp, err = k.client().Do(req)
			if err == nil && resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				err = fmt.Errorf("%s antwortet %d", ch.URL, resp.StatusCode)
			} else if err == nil {
				src = resp.Body
			}
		}
	}
	if err != nil {
		out.Close()
		os.Remove(part)
		return fmt.Errorf("Paket laden: %w", err)
	}
	n, err := io.Copy(out, io.LimitReader(src, ch.Size+1))
	src.Close()
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != ch.Size {
		err = fmt.Errorf("Paket hat %d statt %d Byte", n, ch.Size)
	}
	if err == nil {
		err = release.CheckFile(part, ch.Size, ch.SHA256)
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	return os.Rename(part, dst)
}

// Verify prüft ein Paket: Hash aus der Kanaldatei, Entpacken in einen
// leeren Ordner, Signaturen und Dateien aller Manifeste, gleiche Version wie
// die Kanaldatei. Der Ordner bleibt nicht liegen; Install entpackt neu.
func (k *Checker) Verify(pkg string, ch release.Channel) (Contents, error) {
	if err := release.CheckFile(pkg, ch.Size, ch.SHA256); err != nil {
		return Contents{}, err
	}
	dir, err := os.MkdirTemp(Dir(k.Data), "pruefung-")
	if err != nil {
		return Contents{}, err
	}
	defer os.RemoveAll(dir)
	if err := release.ExtractPackage(pkg, dir); err != nil {
		return Contents{}, err
	}
	return k.verifyDir(dir, ch.Version)
}

// verifyDir prüft wie VerifyDir mit dem geltenden Schlüssel und erklärt
// eine Signatur, die nur unter einem früheren gilt.
func (k *Checker) verifyDir(dir, version string) (Contents, error) {
	cont, err := VerifyDir(dir, k.Key, k.Reserve, version)
	if err != nil {
		if e := k.former(err, func(f ed25519.PublicKey) bool { _, e := VerifyDir(dir, f, k.Reserve, version); return e == nil }); e == ErrFormerKey {
			return cont, fmt.Errorf("Paket %s: %w", version, e)
		}
	}
	return cont, err
}

// VerifyDir prüft einen entpackten Paketordner. Schlüsselwechsel im Paket
// werden vorher angewandt, damit ein Paket mit neuem Schlüssel prüfbar ist.
func VerifyDir(dir string, key, reserve ed25519.PublicKey, version string) (Contents, error) {
	cont := Contents{Version: version}
	var changes []release.Envelope
	for seq := 1; seq <= release.MaxKeyChanges; seq++ {
		e, err := readEnvelope(dir, release.KeyChangeFile(seq))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return cont, err
		}
		changes = append(changes, e)
	}
	if len(changes) > 0 && len(reserve) > 0 {
		key, _, _ = release.Advance(key, 0, reserve, changes)
		cont.KeyChanges = len(changes)
	}
	if e, err := readEnvelope(dir, release.ManifestFile(release.KindServer, version)); err == nil {
		sv, err := release.OpenServer(key, e, version)
		if err != nil {
			return cont, fmt.Errorf("Server-Manifest: %w", err)
		}
		for _, f := range []release.FileRef{sv.Windows, sv.Linux} {
			if err := release.CheckFile(filepath.Join(dir, f.File), f.Size, f.SHA256); err != nil {
				return cont, err
			}
		}
		cont.Server = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return cont, err
	}
	if e, err := readEnvelope(dir, release.ManifestFile(release.KindAgent, version)); err == nil {
		am, err := release.OpenAgent(key, e, version)
		if err != nil {
			return cont, fmt.Errorf("Agent-Manifest: %w", err)
		}
		if err := release.CheckFile(filepath.Join(dir, am.File), am.Size, am.SHA256); err != nil {
			return cont, err
		}
		cont.Agent = am.Version
		re, err := readEnvelope(dir, release.ManifestFile(release.KindRuntime, am.Runtime.Version))
		if err == nil {
			rm, err := release.OpenRuntime(key, re, am.Runtime.Version)
			if err != nil {
				return cont, fmt.Errorf("Laufzeit-Manifest: %w", err)
			}
			if rm.Ref() != am.Runtime {
				return cont, errors.New("Agent nennt ein anderes Laufzeitpaket als das im Paket")
			}
			if err := release.CheckFile(filepath.Join(dir, rm.File), rm.Size, rm.SHA256); err != nil {
				return cont, err
			}
			cont.Runtime = rm.Version
		} else if !errors.Is(err, os.ErrNotExist) {
			return cont, err
		}
		if se, err := readEnvelope(dir, release.ManifestFile(release.KindSetup, version)); err == nil {
			sm, err := release.OpenSetup(key, se, version)
			if err != nil {
				return cont, fmt.Errorf("Setup-Manifest: %w", err)
			}
			if err := sm.Matches(am); err != nil {
				return cont, err
			}
			if err := release.CheckFile(filepath.Join(dir, sm.File), sm.Size, sm.SHA256); err != nil {
				return cont, err
			}
			cont.Setup = true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cont, err
	}
	if !cont.Server && cont.Agent == "" {
		return cont, errors.New("Paket ohne Server und ohne Agent dieser Version")
	}
	return cont, nil
}

func readEnvelope(dir, name string) (release.Envelope, error) {
	payload, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return release.Envelope{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, name+".sig"))
	if err != nil {
		return release.Envelope{}, fmt.Errorf("%s: Signatur fehlt", name)
	}
	sig, err := release.DecodeSignature(b)
	if err != nil {
		return release.Envelope{}, fmt.Errorf("%s: %w", name, err)
	}
	return release.Envelope{Payload: payload, Signature: sig}, nil
}

// OpenLocalPackage prüft ein Paket aus einer Datei (Menü: „Update aus Datei
// übernehmen“), ohne Kanaldatei: Die Version kommt aus dem Dateinamen, die
// Signaturen aus dem Paket selbst.
func (k *Checker) OpenLocalPackage(pkg string) (Contents, error) {
	base := filepath.Base(pkg)
	version := strings.TrimSuffix(strings.TrimPrefix(base, "winfleet-"), ".zip")
	if !protocol.ValidVersion(version) || base != release.PackageFile(version) {
		return Contents{}, fmt.Errorf("%s: kein WinFleet-Paket (winfleet-<version>.zip)", base)
	}
	dir, err := os.MkdirTemp(Dir(k.Data), "pruefung-")
	if err != nil {
		if err := os.MkdirAll(Dir(k.Data), 0o700); err != nil {
			return Contents{}, err
		}
		if dir, err = os.MkdirTemp(Dir(k.Data), "pruefung-"); err != nil {
			return Contents{}, err
		}
	}
	defer os.RemoveAll(dir)
	if err := release.ExtractPackage(pkg, dir); err != nil {
		return Contents{}, err
	}
	return k.verifyDir(dir, version)
}

// ErrNotNewer: Das Paket ist nicht neuer als der laufende Server.
var ErrNotNewer = errors.New("Paket ist nicht neuer als die installierte Version")

// Extract entpackt ein geprüftes Paket für die Installation nach
// data\updates\<version>\ (vorher geleert).
func Extract(data, pkg, version string) (string, error) {
	dir := filepath.Join(Dir(data), version)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, release.ExtractPackage(pkg, dir)
}

// ReadyFile meldet, dass ein Server nach dem Start bereit ist; der
// Hilfsprozess wartet nach dem Tausch darauf.
func ReadyFile(data string) string { return filepath.Join(Dir(data), "ready.json") }

// Ready ist der Inhalt von ReadyFile.
type Ready struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
}

// WriteReady schreibt die Bereitmeldung.
func WriteReady(data, version string, now time.Time) error {
	if err := os.MkdirAll(Dir(data), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(Ready{Version: version, At: now.UTC()})
	return os.WriteFile(ReadyFile(data), b, 0o600)
}

// LoadReady liest die Bereitmeldung.
func LoadReady(data string) (Ready, error) {
	var r Ready
	b, err := os.ReadFile(ReadyFile(data))
	if err != nil {
		return r, err
	}
	return r, protocol.DecodeStrict(bytes.NewReader(b), &r)
}
