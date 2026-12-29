package winget

import (
	"regexp"
	"strings"
)

var reNumeric = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// SameVersion vergleicht zwei Versionen von winget auf Gleichheit.
//
// Katalog und installierte Version unterscheiden sich oft nur in der
// Schreibweise (26.05 gegen 26.05.00.0). Bestehen beide Werte nur aus Ziffern
// und Punkten, wird jedes Segment als Zahl gelesen und Nullen am Ende fallen
// weg. Sonst zählt nur der exakte Text. certain ist falsch, wenn sich zwei
// verschiedene Texte nicht sicher vergleichen lassen (etwa "ad 9.8.0" gegen
// "ad 9.8"); dann darf der Aufrufer weder Erfolg noch Fehler annehmen.
//
// Größer oder kleiner vergleicht WinFleet nie; ob ein Upgrade ansteht, sagt
// IsUpdateAvailable.
func SameVersion(a, b string) (equal, certain bool) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == b {
		return true, true
	}
	if !reNumeric.MatchString(a) || !reNumeric.MatchString(b) {
		return false, false
	}
	sa, sb := segments(a), segments(b)
	if len(sa) != len(sb) {
		return false, true
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false, true
		}
	}
	return true, true
}

// segments liefert die Segmente ohne führende Nullen und ohne Nullsegmente
// am Ende. Als Text verglichen, damit lange Segmente nicht überlaufen.
func segments(v string) []string {
	parts := strings.Split(v, ".")
	for i, p := range parts {
		p = strings.TrimLeft(p, "0")
		if p == "" {
			p = "0"
		}
		parts[i] = p
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return parts
}
