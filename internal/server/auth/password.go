// Package auth enthält die Bausteine der Anmeldung am Webinterface (E10):
// Passwort-Hashes mit Argon2id, TOTP nach RFC 6238, verschlüsselte
// TOTP-Geheimnisse, Wiederherstellungscodes und die Sperre nach
// Fehlversuchen. Datenbank und HTTP kennt das Paket nicht.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id-Parameter. 64 MiB und 3 Durchläufe kosten auf einem üblichen
// Server deutlich unter einer Sekunde. Gespeichert werden sie mit jedem
// Hash, spätere Änderungen gelten also nur für neue Passwörter.
const (
	argonMemory  = 64 * 1024 // KiB
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
)

// Grenzen für Passwörter. Die Obergrenze schützt vor teuren Hashes.
const (
	MinPasswordLen = 12
	MaxPasswordLen = 128
)

// hashSlots begrenzt gleichzeitige Hash-Berechnungen, damit viele parallele
// Anmeldeversuche den Speicher nicht erschöpfen (je Hash 64 MiB).
var hashSlots = make(chan struct{}, 4)

func acquire(ctx context.Context) error {
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release() { <-hashSlots }

// CheckPasswordPolicy prüft ein neues Passwort.
func CheckPasswordPolicy(name, password string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case !utf8.ValidString(password):
		return errors.New("Passwort ist kein gültiger Text")
	case n < MinPasswordLen:
		return fmt.Errorf("Passwort braucht mindestens %d Zeichen", MinPasswordLen)
	case n > MaxPasswordLen:
		return fmt.Errorf("Passwort darf höchstens %d Zeichen haben", MaxPasswordLen)
	case strings.EqualFold(strings.TrimSpace(password), strings.TrimSpace(name)):
		return errors.New("Passwort darf nicht dem Kontonamen entsprechen")
	}
	return nil
}

// HashPassword liefert den Hash im PHC-Format
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func HashPassword(ctx context.Context, password string) (string, error) {
	if len(password) > 4*MaxPasswordLen {
		return "", errors.New("Passwort zu lang")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := acquire(ctx); err != nil {
		return "", err
	}
	defer release()
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// dummyHash dient VerifyPassword für unbekannte Konten, damit die Antwortzeit
// nicht verrät, ob ein Konto existiert.
var dummyHash = func() string {
	h, err := HashPassword(context.Background(), "winfleet-dummy-passwort")
	if err != nil {
		panic(err)
	}
	return h
}()

// VerifyPassword prüft password gegen den gespeicherten Hash. Ist hash leer
// (unbekanntes Konto), wird trotzdem ein Hash berechnet und false geliefert.
func VerifyPassword(ctx context.Context, hash, password string) (bool, error) {
	known := hash != ""
	if !known {
		hash = dummyHash
	}
	if len(password) > 4*MaxPasswordLen {
		return false, nil
	}
	var version int
	var m uint32
	var t uint32
	var p uint8
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("Passwort-Hash in unbekanntem Format")
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("Passwort-Hash mit unbekannter Version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || m > 1<<20 || t == 0 || t > 20 || p == 0 {
		return false, errors.New("Passwort-Hash mit ungültigen Parametern")
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil {
		return false, errors.New("Passwort-Hash beschädigt")
	}
	want, err := enc.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 64 {
		return false, errors.New("Passwort-Hash beschädigt")
	}
	if err := acquire(ctx); err != nil {
		return false, err
	}
	defer release()
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return known && subtle.ConstantTimeCompare(got, want) == 1, nil
}
