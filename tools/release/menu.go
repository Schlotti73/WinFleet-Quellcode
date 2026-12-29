package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// Version des Signier-Werkzeugs, beim Bauen gesetzt.
var Version = "Entwicklung"

// TransportDir ist der Ordner auf dem Transport-Stick (E26).
const TransportDir = "WinFleet-Releases"

// Alle Texte des Menüs stehen hier (E33).
const (
	txtTitle      = "WinFleet-Signieren %s"
	txtGroupMain  = "Signieren"
	txtGroupKey   = "Schlüssel"
	txtSign       = "Signieren und Paket erstellen"
	txtPromote    = "Vorschau als stabil übernehmen"
	txtCheck      = "Signiertes Paket prüfen"
	txtPasswd     = "Passwort des Schlüssels ändern"
	txtBackup     = "Sicherungskopie des Schlüssels auf weiteren Stick"
	txtProtect    = "Alten Schlüssel (PEM) mit Passwort schützen"
	txtReserve    = "Notfallschlüssel erzeugen"
	txtNoKeyStick = "Kein Schlüssel-Stick gefunden. Stick mit winfleet-release.wfkey einstecken."
	txtNoTransfer = "Kein Transport-Stick gefunden. Stick mit dem Ordner " + TransportDir + " einstecken."
	txtSameStick  = "ACHTUNG: Schlüssel und Releases liegen auf demselben Stick. Nach E26 gehört der Schlüssel auf einen eigenen Stick, der nur an diesen Rechner kommt."
)

// drives liefert die Laufwerke, auf denen gesucht wird; in Tests ersetzt.
var drives = console.RemovableDrives

type sticks struct {
	key, reserve, pem []string // Dateien
	transport         []string // Ordner WinFleet-Releases
}

func findSticks() sticks {
	var s sticks
	main, _ := expectedKey("")
	reserve, _ := trust.ReserveKey()
	for _, d := range drives() {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			switch {
			case e.IsDir() && strings.EqualFold(e.Name(), TransportDir):
				s.transport = append(s.transport, p)
			case e.Type().IsRegular() && release.IsKeyFileName(e.Name()):
				b, err := release.ReadKeyFile(p)
				if err != nil {
					continue
				}
				pub, _ := release.KeyFilePublic(b)
				switch {
				case main != nil && pub.Equal(main):
					s.key = append(s.key, p)
				case reserve != nil && pub.Equal(reserve):
					s.reserve = append(s.reserve, p)
				}
			case e.Type().IsRegular() && strings.EqualFold(filepath.Ext(e.Name()), ".key"):
				if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("BEGIN PRIVATE KEY")) {
					s.pem = append(s.pem, p)
				}
			}
		}
	}
	return s
}

// releaseDirs sind die Release-Ordner auf dem Transport-Stick, neueste zuerst.
func releaseDirs(transport string) []string {
	entries, err := os.ReadDir(transport)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			if items, err := scan(filepath.Join(transport, e.Name())); err == nil && len(items) > 0 {
				out = append(out, filepath.Join(transport, e.Name()))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return release.Compare(filepath.Base(out[i]), filepath.Base(out[j])) > 0 })
	return out
}

func selfSum() string {
	exe, err := os.Executable()
	if err != nil {
		return "?"
	}
	sum, _, err := release.FileSHA256(exe)
	if err != nil {
		return "?"
	}
	return sum
}

func runMenu() {
	c := console.Std()
	main, mainErr := expectedKey("")
	m := &console.Menu{IO: c, Exit: "Beenden"}
	m.Header = func() string {
		s := findSticks()
		var b strings.Builder
		fmt.Fprintf(&b, txtTitle+"\nDieses Werkzeug: SHA-256 %s\n\n", Version, selfSum())
		if mainErr != nil {
			fmt.Fprintf(&b, "FEHLER: %v\n", mainErr)
		}
		switch len(s.key) {
		case 0:
			b.WriteString(txtNoKeyStick + "\n")
		default:
			fmt.Fprintf(&b, "Schlüssel:        %s (passt zum Agent)\n", strings.Join(s.key, ", "))
		}
		if len(s.transport) == 0 {
			b.WriteString(txtNoTransfer + "\n")
		}
		for _, t := range s.transport {
			fmt.Fprintf(&b, "Transport-Stick:  %s – %d Release-Ordner\n", t, len(releaseDirs(t)))
			for _, k := range s.key {
				if strings.EqualFold(filepath.VolumeName(k), filepath.VolumeName(t)) {
					b.WriteString(txtSameStick + "\n")
				}
			}
		}
		if len(s.pem) > 0 {
			fmt.Fprintf(&b, "\nUnverschlüsselter Schlüssel gefunden: %s – bitte mit Punkt „%s“ umstellen.\n", strings.Join(s.pem, ", "), txtProtect)
		}
		return b.String()
	}
	_, reserveErr := trust.ReserveKey()
	m.Items = []console.Item{
		{Group: txtGroupMain, Label: txtSign, Run: func() error { return menuSign(c, main) }},
		{Group: txtGroupMain, Label: txtPromote, Run: func() error { return menuPromote(c, main) }},
		{Group: txtGroupMain, Label: txtCheck, Run: func() error { return menuCheck(c, main) }},
		{Group: txtGroupKey, Label: txtPasswd, Run: func() error {
			k, err := pickKey(c)
			if err != nil {
				return err
			}
			return changePassword(k)
		}},
		{Group: txtGroupKey, Label: txtBackup, Run: func() error { return menuBackup(c) }},
		{Group: txtGroupKey, Label: txtProtect, Hidden: func() bool { return len(findSticks().pem) == 0 }, Run: func() error {
			s := findSticks()
			i, err := c.Choose("Unverschlüsselter Schlüssel", s.pem)
			if err != nil {
				return err
			}
			return protect(s.pem[i], "", "", c.Confirm)
		}},
		{Group: txtGroupKey, Label: txtReserve, Hidden: func() bool { return !errors.Is(reserveErr, trust.ErrNoReserve) }, Run: func() error {
			return menuReserve(c)
		}},
	}
	m.Run()
}

func pickKey(c *console.IO) (string, error) {
	s := findSticks()
	if len(s.key) == 0 {
		return "", errors.New(txtNoKeyStick)
	}
	i, err := c.Choose("Schlüssel", s.key)
	if err != nil {
		return "", err
	}
	return s.key[i], nil
}

func pickTransport(c *console.IO) (string, error) {
	s := findSticks()
	if len(s.transport) == 0 {
		return "", errors.New(txtNoTransfer)
	}
	i, err := c.Choose("Transport-Stick", s.transport)
	if err != nil {
		return "", err
	}
	for _, k := range s.key {
		if strings.EqualFold(filepath.VolumeName(k), filepath.VolumeName(s.transport[i])) {
			c.Printf("%s\n", txtSameStick)
			if !c.Confirm("Trotzdem fortfahren?") {
				return "", console.ErrAbort
			}
		}
	}
	return s.transport[i], nil
}

func menuSign(c *console.IO, main ed25519.PublicKey) error {
	if main == nil {
		return errors.New("kein Release-Schlüssel in diesem Werkzeug")
	}
	key, err := pickKey(c)
	if err != nil {
		return err
	}
	t, err := pickTransport(c)
	if err != nil {
		return err
	}
	dirs := releaseDirs(t)
	names := make([]string, len(dirs))
	for i, d := range dirs {
		names[i] = filepath.Base(d)
		if todo, err := unsigned(d, main); err == nil && len(todo) > 0 {
			names[i] += fmt.Sprintf("  (%d Manifest(e) unsigniert)", len(todo))
		}
		if _, err := os.Stat(filepath.Join(t, release.PackageFile(filepath.Base(d)))); err == nil {
			names[i] += "  (Paket schon erstellt)"
		}
	}
	i, err := c.Choose("Release", names)
	if err != nil {
		return err
	}
	c.Printf("\nKanal: „vorschau“ für den eigenen Pilot, „stabil“ für alle Anwender (erst ab 1.0.0).\n")
	ch, err := c.Ask("Kanal", release.ChannelPreview)
	if err != nil {
		return err
	}
	return publish(publishOpts{dir: dirs[i], keyPath: key, channel: ch, outRoot: t, ask: c.Confirm})
}

func menuPromote(c *console.IO, main ed25519.PublicKey) error {
	key, err := pickKey(c)
	if err != nil {
		return err
	}
	t, err := pickTransport(c)
	if err != nil {
		return err
	}
	p, err := loadChannel(filepath.Join(t, release.ChannelFile(release.ChannelPreview)), main, release.ChannelPreview)
	if err != nil {
		return err
	}
	return publish(publishOpts{keyPath: key, outRoot: t, promoted: &p, ask: c.Confirm})
}

func loadChannel(path string, pub ed25519.PublicKey, channel string) (release.Channel, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return release.Channel{}, err
	}
	b, err := os.ReadFile(path + ".sig")
	if err != nil {
		return release.Channel{}, fmt.Errorf("%s: Signatur fehlt", filepath.Base(path))
	}
	sig, err := release.DecodeSignature(b)
	if err != nil {
		return release.Channel{}, err
	}
	return release.OpenChannel(pub, release.Envelope{Payload: payload, Signature: sig}, channel)
}

func menuCheck(c *console.IO, main ed25519.PublicKey) error {
	t, err := pickTransport(c)
	if err != nil {
		return err
	}
	for _, ch := range []string{release.ChannelPreview, release.ChannelStable} {
		f := filepath.Join(t, release.ChannelFile(ch))
		if _, err := os.Stat(f); err != nil {
			continue
		}
		cf, err := loadChannel(f, main, ch)
		if err != nil {
			c.Printf("%s: FEHLER %v\n", filepath.Base(f), err)
			continue
		}
		c.Printf("%s: Version %s, %s\n", filepath.Base(f), cf.Version, cf.File)
		if err := checkPackage(filepath.Join(t, cf.File), main, cf); err != nil {
			c.Printf("  Paket: FEHLER %v\n", err)
		} else {
			c.Printf("  Paket geprüft: Hash, Signaturen und Dateien in Ordnung.\n")
		}
	}
	return nil
}

func menuBackup(c *console.IO) error {
	key, err := pickKey(c)
	if err != nil {
		return err
	}
	var others []string
	for _, d := range drives() {
		if !strings.EqualFold(filepath.VolumeName(d), filepath.VolumeName(key)) {
			others = append(others, d)
		}
	}
	i, err := c.Choose("Zielstick für die Kopie", others)
	if err != nil {
		return fmt.Errorf("zweiten Stick einstecken: %w", err)
	}
	dst := filepath.Join(others[i], filepath.Base(key))
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("%s gibt es schon", dst)
	}
	b, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		return err
	}
	back, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(back, b) {
		return errors.New("Kopie weicht ab; Stick prüfen")
	}
	c.Printf("Kopie geschrieben und verglichen: %s\nSie hat dasselbe Passwort. Stick in den Tresor.\n", dst)
	return nil
}

func menuReserve(c *console.IO) error {
	c.Printf("Der Notfallschlüssel (E27) kommt auf einen eigenen Stick an einem anderen Ort und bekommt ein eigenes\n" +
		"Passwort. Im Alltag wird er nie benutzt. Seinen öffentlichen Teil legt dieses Werkzeug auf den Transport-Stick;\n" +
		"er kommt am Entwicklungsrechner nach internal/agent/trust/release_ed25519_reserve.pub.\n\n")
	var all []string
	all = append(all, drives()...)
	i, err := c.Choose("Stick für den Notfallschlüssel", all)
	if err != nil {
		return err
	}
	t, err := pickTransport(c)
	if err != nil {
		return err
	}
	if strings.EqualFold(filepath.VolumeName(all[i]), filepath.VolumeName(t)) {
		return errors.New("der Notfallschlüssel gehört nicht auf den Transport-Stick")
	}
	return keygen(filepath.Join(all[i], "winfleet-release-notfall.wfkey"), filepath.Join(t, "release_ed25519_reserve.pub"), true, false)
}
