package main

import (
	"archive/zip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// DefaultBaseURL ist die Adresse der Pakete im Veröffentlichungs-Repository
// (E29); %s ist die Version.
const DefaultBaseURL = "https://github.com/Schlotti73/WinFleet-Releases/releases/download/v%s/"

type publishOpts struct {
	dir      string // signierter oder zu signierender Release-Ordner
	keyPath  string
	pubHex   string
	channel  string
	baseURL  string
	outRoot  string // Ziel für Paket, Kanaldatei und Protokoll (Standard: Elternordner von dir)
	notes    string // Hinweise für Anwender (Standard: Notiz des Agent- oder Server-Manifests)
	yes      bool
	history  string // zuletzt veröffentlichte Version je Kanal
	ask      func(string) bool
	promoted *release.Channel // „Vorschau als stabil übernehmen“: kein neues Paket
}

func publishCmd(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	var o publishOpts
	fs.StringVar(&o.keyPath, "key", "", "Schlüsseldatei (.wfkey)")
	fs.StringVar(&o.pubHex, "pub", "", "nur VM-Probe: anderer erwarteter öffentlicher Schlüssel (Hex)")
	fs.StringVar(&o.channel, "channel", release.ChannelPreview, "Kanal: vorschau oder stabil")
	fs.StringVar(&o.baseURL, "base-url", DefaultBaseURL, "Adresse der Pakete, %s ist die Version")
	fs.StringVar(&o.outRoot, "out", "", "Ziel für Paket und Kanaldatei (Standard: Elternordner des Release-Ordners)")
	fs.StringVar(&o.notes, "notes", "", "Hinweise für Anwender in der Kanaldatei")
	fs.BoolVar(&o.yes, "yes", false, "ohne Rückfrage")
	fs.StringVar(&o.history, "history", "", "nur VM-Probe: anderer Verlauf der Veröffentlichungen statt des auf diesem Rechner")
	fs.Parse(args)
	if o.keyPath == "" || fs.NArg() != 1 {
		return errors.New("-key und genau ein Release-Ordner nötig")
	}
	o.dir = fs.Arg(0)
	o.ask = confirm
	return publish(o)
}

// publish signiert in einem Schritt mit einer Passworteingabe (E31): alle
// noch unsignierten Manifeste, dann das Paket, dann die Kanaldatei. Danach
// prüft es alles wie der Server und schreibt ein Protokoll.
func publish(o publishOpts) error {
	if o.promoted != nil {
		o.channel = release.ChannelStable
	}
	if o.channel != release.ChannelStable && o.channel != release.ChannelPreview {
		return fmt.Errorf("Kanal %q unbekannt (vorschau oder stabil)", o.channel)
	}
	if o.baseURL == "" {
		o.baseURL = DefaultBaseURL
	}
	if o.history == "" {
		o.history = historyPath()
	}
	if o.ask == nil {
		o.ask = confirm
	}
	want, err := expectedKey(o.pubHex)
	if err != nil {
		return err
	}
	if o.promoted != nil {
		return promote(o, want)
	}
	if o.outRoot == "" {
		o.outRoot = filepath.Dir(filepath.Clean(o.dir))
	}
	fmt.Println("Prüfe den Release-Ordner …")
	if err := checkComplete(o.dir); err != nil {
		return err
	}
	items, err := scan(o.dir)
	if err != nil {
		return err
	}
	version, notes, err := packageVersion(items)
	if err != nil {
		return err
	}
	if o.notes == "" {
		o.notes = notes
	}
	todo, err := unsigned(o.dir, want)
	if err != nil {
		return err
	}
	for _, n := range []string{release.NoticesFile, release.LicenseFile} {
		if _, err := os.Stat(filepath.Join(o.dir, n)); err != nil {
			return fmt.Errorf("%s fehlt im Release-Ordner (E32); mit tools/release build neu bauen", n)
		}
	}
	if err := o.checkHistory(version); err != nil {
		return err
	}

	fmt.Printf("\nRelease %s für den Kanal „%s“\n\n", version, o.channel)
	for _, it := range items {
		mark := "schon signiert"
		for _, t := range todo {
			if t.name == it.name {
				mark = "wird signiert"
			}
		}
		fmt.Printf("  [%s] %s\n", mark, it.summary())
	}
	pkgPath := filepath.Join(o.outRoot, release.PackageFile(version))
	fmt.Printf("\nDanach: Paket %s und %s.\n", pkgPath, release.ChannelFile(o.channel))
	if o.notes != "" {
		fmt.Printf("Hinweise für Anwender: %s\n", o.notes)
	}
	if !o.yes && !o.ask("Alles mit dem Release-Schlüssel signieren und das Paket erstellen?") {
		return errors.New("abgebrochen")
	}
	key, err := openKey(o.keyPath, want, "Release-Schlüssel")
	if err != nil {
		return err
	}
	defer release.Wipe(key)

	if err := signItems(o.dir, key, todo); err != nil {
		return err
	}
	if err := verify(o.dir, want); err != nil {
		return fmt.Errorf("Selbstprüfung des Release-Ordners: %w", err)
	}
	if err := writePackage(o.dir, pkgPath); err != nil {
		return err
	}
	sum, size, err := fileSum(pkgPath)
	if err != nil {
		return err
	}
	ch := release.Channel{Kind: release.KindChannel, Channel: o.channel, Version: version, File: release.PackageFile(version),
		URL: fmt.Sprintf(o.baseURL, version) + release.PackageFile(version), Size: size, SHA256: sum,
		Created: time.Now().UTC().Truncate(time.Second), Notes: o.notes}
	if err := writeChannel(o.outRoot, ch, key, want); err != nil {
		return err
	}
	if err := checkPackage(pkgPath, want, ch); err != nil {
		return fmt.Errorf("Selbstprüfung des Pakets: %w", err)
	}
	if err := o.remember(version); err != nil {
		return err
	}
	restoreSum, err := placeRestore(o.dir, o.outRoot, version)
	if err != nil {
		return err
	}
	return writeProtocol(o.outRoot, version, ch, items, restoreSum)
}

// placeRestore legt winfleet-restore.exe neben das Paket und liefert ihren
// SHA-256. Release-Ordner von früher haben sie nicht, dann ist er leer.
func placeRestore(dir, outRoot, version string) (string, error) {
	src := filepath.Join(dir, release.RestoreFile)
	if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	want, _, err := fileSum(src)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(outRoot, release.RestoreAsset(version))
	if have, _, err := fileSum(dst); err == nil && have == want {
		return want, nil // von einem früheren Aufruf
	}
	if err := copyFile(src, dst); err != nil {
		return "", err
	}
	if have, _, err := fileSum(dst); err != nil || have != want {
		return "", fmt.Errorf("%s falsch kopiert: %w", filepath.Base(dst), errors.Join(err, errors.New("Prüfsumme stimmt nicht")))
	}
	return want, nil
}

// packageVersion ist die Version des Pakets: die des Servers und, falls
// enthalten, des Agents (eine Nummer für beide).
func packageVersion(items []item) (string, string, error) {
	var version, notes string
	for _, it := range items {
		switch it.kind {
		case release.KindServer:
			if version != "" && version != it.version {
				return "", "", fmt.Errorf("Server %s und Agent %s im selben Ordner: ein Paket hat eine Version", it.version, version)
			}
			version = it.version
			if notes == "" {
				notes = it.server.Notes
			}
		case release.KindAgent:
			if version != "" && version != it.version {
				return "", "", fmt.Errorf("Agent %s und Server %s im selben Ordner: ein Paket hat eine Version", it.version, version)
			}
			version = it.version
			notes = it.agent.Notes
		}
	}
	if version == "" {
		return "", "", errors.New("weder Server- noch Agent-Manifest im Ordner")
	}
	return version, notes, nil
}

// writePackage packt die Dateien des Release-Ordners in das Paket.
func writePackage(dir, dst string) error {
	names, err := release.PackageNames(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	for _, n := range names {
		src, err := os.Open(filepath.Join(dir, n))
		if err != nil {
			f.Close()
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: time.Now()})
		if err == nil {
			_, err = io.Copy(w, src)
		}
		src.Close()
		if err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func writeChannel(outRoot string, ch release.Channel, key ed25519.PrivateKey, want ed25519.PublicKey) error {
	if err := ch.Validate(); err != nil {
		return err
	}
	b, err := release.Marshal(ch)
	if err != nil {
		return err
	}
	env := release.Envelope{Payload: b, Signature: release.Sign(key, b)}
	if _, err := release.OpenChannel(want, env, ch.Channel); err != nil {
		return err
	}
	name := filepath.Join(outRoot, release.ChannelFile(ch.Channel))
	if err := os.WriteFile(name, b, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(name+".sig", release.EncodeSignature(env.Signature), 0o644); err != nil {
		return err
	}
	fmt.Printf("signiert: %s (%s %s)\n", filepath.Base(name), ch.Channel, ch.Version)
	return nil
}

// checkPackage prüft das fertige Paket so, wie es der Server tut: Hash aus
// der Kanaldatei, Entpacken, alle Signaturen und Dateien.
func checkPackage(pkgPath string, want ed25519.PublicKey, ch release.Channel) error {
	if err := release.CheckFile(pkgPath, ch.Size, ch.SHA256); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "winfleet-paket-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := release.ExtractPackage(pkgPath, tmp); err != nil {
		return err
	}
	return verify(tmp, want)
}

// promote übernimmt die Version der Vorschau in den Kanal „stabil“, ohne
// neues Paket: Nur aktuell.json wird neu signiert (E29).
func promote(o publishOpts, want ed25519.PublicKey) error {
	p := *o.promoted
	if p.Channel != release.ChannelPreview {
		return errors.New("übernehmen geht nur aus dem Kanal „vorschau“")
	}
	o.channel = release.ChannelStable
	if err := o.checkHistory(p.Version); err != nil {
		return err
	}
	fmt.Printf("\nVorschau %s (Paket %s, SHA-256 %s) als stabil übernehmen.\n", p.Version, p.File, p.SHA256)
	if !o.yes && !o.ask("aktuell.json für diese Version signieren?") {
		return errors.New("abgebrochen")
	}
	key, err := openKey(o.keyPath, want, "Release-Schlüssel")
	if err != nil {
		return err
	}
	defer release.Wipe(key)
	ch := p
	ch.Channel = release.ChannelStable
	ch.Created = time.Now().UTC().Truncate(time.Second)
	if err := writeChannel(o.outRoot, ch, key, want); err != nil {
		return err
	}
	return o.remember(p.Version)
}

// Verlauf der Veröffentlichungen auf dem Signier-Rechner: Ein Kanal geht
// nie rückwärts.
type history map[string]string // Kanal → Version

func historyPath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "WinFleet-Signieren", "veroeffentlicht.json")
}

func (o publishOpts) loadHistory() (history, error) {
	h := history{}
	b, err := os.ReadFile(o.history)
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	return h, json.Unmarshal(b, &h)
}

func (o publishOpts) checkHistory(version string) error {
	h, err := o.loadHistory()
	if err != nil {
		return fmt.Errorf("Verlauf %s: %w", o.history, err)
	}
	last := h[o.channel]
	switch c := release.Compare(version, last); {
	case last == "":
	case c < 0:
		return fmt.Errorf("im Kanal „%s“ ist schon %s veröffentlicht; %s wäre rückwärts und wird abgelehnt", o.channel, last, version)
	case c == 0:
		if !o.yes && !o.ask(fmt.Sprintf("%s ist im Kanal „%s“ schon veröffentlicht. Dieselbe Version neu signieren (Nachbessern)?", version, o.channel)) {
			return errors.New("abgebrochen")
		}
	}
	return nil
}

func (o publishOpts) remember(version string) error {
	h, err := o.loadHistory()
	if err != nil {
		return err
	}
	h[o.channel] = version
	b, _ := json.MarshalIndent(h, "", "  ")
	if err := os.MkdirAll(filepath.Dir(o.history), 0o700); err != nil {
		return err
	}
	return os.WriteFile(o.history, b, 0o600)
}

// writeProtocol hält die Vergleichswerte fest, die in die Beschreibung des
// Releases auf GitHub gehören.
func writeProtocol(outRoot, version string, ch release.Channel, items []item, restoreSum string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "WinFleet %s signiert am %s\r\n\r\n", version, time.Now().Format("2006-01-02 15:04"))
	fmt.Fprintf(&b, "Kanal:   %s (%s)\r\nPaket:   %s\r\n         %d Byte, SHA-256 %s\r\nAdresse: %s\r\n\r\n", ch.Channel,
		release.ChannelFile(ch.Channel), ch.File, ch.Size, ch.SHA256, ch.URL)
	for _, it := range items {
		switch it.kind {
		case release.KindSetup:
			fmt.Fprintf(&b, "SHA-256 des MSI %s: %s\r\n", it.setup.File, it.setup.SHA256)
		case release.KindServer:
			fmt.Fprintf(&b, "SHA-256 von %s: %s\r\nSHA-256 von %s: %s\r\n", it.server.Windows.File, it.server.Windows.SHA256,
				it.server.Linux.File, it.server.Linux.SHA256)
		case release.KindAgent:
			fmt.Fprintf(&b, "SHA-256 von %s: %s\r\n", it.agent.File, it.agent.SHA256)
		}
	}
	what := "Paket"
	if restoreSum != "" {
		fmt.Fprintf(&b, "SHA-256 von %s: %s\r\n", release.RestoreAsset(version), restoreSum)
		what = "Paket und " + release.RestoreAsset(version)
	}
	b.WriteString("\r\nNächster Schritt am Entwicklungsrechner: " + what + " als GitHub Release v" + version + " in WinFleet-Releases hochladen,\r\n")
	b.WriteString(release.ChannelFile(ch.Channel) + " und " + release.ChannelFile(ch.Channel) + ".sig einchecken, diese Werte in die Release-Beschreibung.\r\n")
	name := filepath.Join(outRoot, "Signiert-"+version+".txt")
	if err := os.WriteFile(name, []byte(b.String()), 0o644); err != nil {
		return err
	}
	fmt.Print("\n" + strings.ReplaceAll(b.String(), "\r\n", "\n"))
	fmt.Println("Protokoll:", name)
	return nil
}
