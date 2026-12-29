// Package trust enthält den öffentlichen Offline-Schlüssel, mit dem
// Agent-Releases und Laufzeitpakete signiert werden (E7). Agent und Server
// nutzen ihn; der Agent prüft damit jedes Update, der Server jeden Import.
//
// Für die VM-Proben gibt es Test-Builds mit eigenem Schlüssel: nur mit dem
// Build-Tag releasetestkey und dem Schlüssel per
// -ldflags "-X github.com/Schlotti73/WinFleet/internal/agent/trust.TestKey=<hex>".
// Ohne Tag wird TestKey nie ausgewertet; tools/release baut nie mit Tag.
package trust

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/release"
)

//go:embed release_ed25519.pub
var releaseKey string

//go:embed release_ed25519_reserve.pub
var reserveKey string

// TestKey ist der öffentliche Schlüssel eines Test-Builds (Hex). Nur mit
// Build-Tag releasetestkey wirksam.
var TestKey string

// TestReserveKey ist der Notfallschlüssel eines Test-Builds (Hex). Nur mit
// Build-Tag releasetestkey wirksam.
var TestReserveKey string

// ErrNoKey heißt: In diesem Build steckt noch kein Schlüssel. Dann nimmt der
// Agent keine Updates an.
var ErrNoKey = errors.New("kein Release-Schlüssel im Agent; Updates werden abgelehnt")

// ErrNoReserve heißt: In diesem Build steckt kein Notfallschlüssel. Dann
// nimmt der Agent keine Schlüsselwechsel an (E27).
var ErrNoReserve = errors.New("kein Notfallschlüssel im Agent; Schlüsselwechsel werden abgelehnt")

// ReleaseKey liefert den eingebauten Hauptschlüssel. Nach einem
// Schlüsselwechsel gilt stattdessen der gespeicherte (Current).
func ReleaseKey() (ed25519.PublicKey, error) {
	s := strings.TrimSpace(releaseKey)
	if testBuild {
		if strings.TrimSpace(TestKey) == "" {
			return nil, errors.New("Test-Build ohne Testschlüssel")
		}
		s = strings.TrimSpace(TestKey)
	}
	k, err := parseKey(s)
	if errors.Is(err, errPlaceholder) {
		return nil, ErrNoKey
	}
	return k, err
}

// ReserveKey liefert den eingebauten Notfallschlüssel. Er prüft nur
// Schlüsselwechsel, nie Releases.
func ReserveKey() (ed25519.PublicKey, error) {
	s := reserveKey
	if testBuild {
		s = TestReserveKey
	}
	k, err := parseKey(s)
	if errors.Is(err, errPlaceholder) {
		return nil, ErrNoReserve
	}
	if err == nil {
		if main, _ := ReleaseKey(); main != nil && main.Equal(k) {
			return nil, errors.New("Notfallschlüssel gleich dem Hauptschlüssel")
		}
	}
	return k, err
}

var errPlaceholder = errors.New("Platzhalter")

// parseKey liest eine Schlüsseldatei: eine Zeile Hex, Zeilen mit # sind
// Kommentare. Nur Kommentare heißt: noch kein Schlüssel.
func parseKey(s string) (ed25519.PublicKey, error) {
	var hexKey string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hexKey != "" {
			return nil, errors.New("Schlüsseldatei im Agent mit mehr als einem Schlüssel")
		}
		hexKey = line
	}
	if hexKey == "" {
		return nil, errPlaceholder
	}
	b, err := hex.DecodeString(hexKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("Release-Schlüssel im Agent beschädigt")
	}
	return ed25519.PublicKey(b), nil
}

// Current liefert den geltenden Release-Schlüssel: den nach einem
// Schlüsselwechsel in statePath gespeicherten, sonst den eingebauten. seq ist
// die Nummer des letzten angewandten Wechsels (0 ohne Wechsel).
func Current(statePath string) (key ed25519.PublicKey, seq int, err error) {
	base, err := ReleaseKey()
	if err != nil {
		return nil, 0, err
	}
	return release.LoadKeyState(statePath, base)
}

// TestBuild meldet, ob dieser Build einem Testschlüssel vertraut. Agent und
// Server schreiben das beim Start deutlich ins Log.
func TestBuild() bool { return testBuild }
