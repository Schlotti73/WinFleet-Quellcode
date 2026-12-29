// Package about hält, was Webinterface, Konsolenmenü und Paket über WinFleet
// selbst sagen (E32, E33): Lizenz, Hinweise zur Nutzung, Drittanbieter und die
// Adressen von Quellcode und Versionen.
package about

import (
	_ "embed"
	"strings"
)

// Texte, an einer Stelle gesammelt (E33).
const (
	Name    = "WinFleet"
	Tagline = "Windows Update, winget und Defender für die PCs im eigenen Netz, mit eigenem Server ohne Cloud."
	// License ist die Kurzform der Lizenz.
	License = "Freie Software unter der Open-Source-Lizenz für die Europäische Union (EUPL), Version 1.2. Nutzen, ändern und weitergeben ist erlaubt, auch in Firmen; wer WinFleet weitergibt, gibt Lizenz und Quellcode mit. Privates Projekt ohne Gewähr, Nutzung auf eigene Gefahr."
	// Notices nennt die Datei mit den Lizenzen der Drittanbieter.
	Notices = "Die Lizenzen der mitgelieferten Bestandteile (Go, Go-Module, PowerShell 7, Microsoft.WinGet.Client) stehen in DRITTANBIETER.txt im Paket und im Programmordner."
	// Source ist das öffentliche Repository mit dem Quellcode. Die EUPL
	// verlangt den Verweis darauf (Artikel 3), solange es Pakete gibt.
	Source = "https://github.com/Schlotti73/WinFleet-Quellcode"
	// Releases ist die Seite mit allen Versionen und Prüfwerten.
	Releases = "https://github.com/Schlotti73/WinFleet-Releases"
)

//go:embed hinweise.txt
var hints string

// Wortlaut aus dem Durchführungsbeschluss (EU) 2017/863, nur umbrochen. Nie
// ändern: Die EUPL ist nur in dieser Fassung die EUPL.
//
//go:embed eupl-1.2.txt
var eupl string

// Hints sind Urheberrechtsvermerk und Hinweise zur Nutzung.
func Hints() string { return strings.ReplaceAll(hints, "\r\n", "\n") }

// EUPL ist der unveränderte Lizenztext.
func EUPL() string { return strings.ReplaceAll(eupl, "\r\n", "\n") }

// LicenseText ist LICENSE.txt im Paket: Hinweise und Lizenz in einer Datei,
// denn installierte Server lehnen ein Paket mit unbekannten Dateinamen ab.
func LicenseText() string {
	return Hints() + "\n" + strings.Repeat("=", 78) + "\n\n" + EUPL()
}
