// release baut, signiert und prüft Agent-Releases, Laufzeitpakete und
// Setups (E7).
//
//	go run ./tools/release keygen -private E:\winfleet-release.wfkey
//	go run ./tools/release build -version 0.8.0 -min-version 0.7.0
//	go run ./tools/release setup dist\release\0.9.0   (MSI eines älteren Release)
//	winfleet-release.exe protect -key E:\winfleet-release.key   (alter PEM-Schlüssel, E25)
//	winfleet-release.exe sign -key E:\winfleet-release.wfkey dist\release\0.8.0
//	go run ./tools/release verify dist\release\0.8.0
//
// Der private Schlüssel gehört auf einen Datenträger, der sonst offline
// liegt, und nie ins Repository, auf den Server oder einen PC im Netz. Bauen
// und Signieren sind getrennte Schritte: build läuft auf dem
// Entwicklungsrechner, sign auf dem Offline-Rechner mit der eigenständigen
// winfleet-release.exe. Der private Schlüssel liegt nur als .wfkey mit
// Passwort vor (E25) und wird nie ausgegeben.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
)

func main() {
	if len(os.Args) < 2 {
		// Doppelklick: Menü (E31).
		runMenu()
		return
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygenCmd(os.Args[2:])
	case "protect":
		err = protectCmd(os.Args[2:])
	case "passwd":
		err = passwdCmd(os.Args[2:])
	case "keychange":
		err = keychangeCmd(os.Args[2:])
	case "publish":
		err = publishCmd(os.Args[2:])
	case "build":
		err = buildCmd(os.Args[2:])
	case "sign":
		err = signCmd(os.Args[2:])
	case "verify":
		err = verifyCmd(os.Args[2:])
	case "setup":
		err = setupCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  release keygen -private <Pfad auf Offline-Datenträger>.wfkey [-reserve] [-replace] [-public <pub-Datei>]
  release protect -key <alter Schlüssel als PEM> [-out <neue .wfkey>]
  release passwd -key <.wfkey>
  release keychange -reserve-key <Notfall.wfkey> -new-pub <hex> [-seq 1] -out <release-ordner>
  release build  -version 0.8.0 -min-version 0.7.0 [-runtime-zip <zip>] [-out dist/release/<version>] [-notes text] [-skip-tests] [-no-msi]
  release setup  <release-ordner>   (Setup-Manifest für ein schon gebautes MSI)
  release sign   -key <Pfad zur .wfkey> [-yes] <release-ordner>
  release verify [-pub <hex>] <release-ordner>
  release publish -key <.wfkey> [-channel vorschau|stabil] [-notes text] <release-ordner>
  release        (ohne Angaben, per Doppelklick: Menü)`)
	os.Exit(2)
}

func keygenCmd(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	priv := fs.String("private", "", "Zieldatei des privaten Schlüssels (.wfkey, darf nicht existieren)")
	reserve := fs.Bool("reserve", false, "Notfallschlüssel erzeugen (E27) statt des Hauptschlüssels")
	replace := fs.Bool("replace", false, "nur im Ernstfall: neuen Hauptschlüssel erzeugen, obwohl es einen gibt (danach keychange)")
	pub := fs.String("public", "", "Datei des öffentlichen Schlüssels (Standard: internal/agent/trust/release_ed25519.pub bzw. …_reserve.pub)")
	fs.Parse(args)
	if *pub == "" {
		name := "release_ed25519.pub"
		if *reserve {
			name = "release_ed25519_reserve.pub"
		}
		*pub = filepath.Join("internal", "agent", "trust", name)
	}
	return keygen(*priv, *pub, *reserve, *replace)
}

func keygen(privPath, pubPath string, reserve, replace bool) error {
	if b, err := os.ReadFile(pubPath); err == nil && hasKey(b) && !replace {
		if reserve {
			return fmt.Errorf("%s enthält schon einen Notfallschlüssel", pubPath)
		}
		return fmt.Errorf("%s enthält schon einen Schlüssel; ein neuer Schlüssel macht alle ausgerollten Agents unaktualisierbar (im Ernstfall -replace und keychange)", pubPath)
	}
	pk, err := generateKey(privPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pk)+"\n"), 0o644); err != nil {
		return err
	}
	what := "Hauptschlüssel"
	if reserve {
		what = "Notfallschlüssel (eigener Stick, eigenes Passwort, anderer Ort; im Alltag nie benutzen)"
	}
	fmt.Printf("%s\nprivat:     %s (offline aufbewahren, Sicherungskopie anlegen)\nöffentlich: %s (einchecken)\n", what, privPath, pubPath)
	return nil
}

// hasKey meldet, ob eine .pub-Datei einen Schlüssel enthält (nicht nur
// Kommentare).
func hasKey(b []byte) bool {
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

// expectedKey ist der Schlüssel, gegen den sign und verify prüfen: der in
// dieses Werkzeug eingebaute oder ausdrücklich ein anderer (VM-Proben).
func expectedKey(pubHex string) (ed25519.PublicKey, error) {
	if pubHex != "" {
		return parsePub(pubHex)
	}
	return trust.ReleaseKey()
}

func confirm(prompt string) bool {
	fmt.Print(prompt + " (ja/nein): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "ja")
}
