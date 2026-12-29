package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP nach RFC 6238 mit den Werten, die alle üblichen Authenticator-Apps
// verstehen: SHA-1, 6 Stellen, 30 Sekunden.
const (
	totpPeriod = 30
	totpDigits = 6
	// TOTPSkew ist die erlaubte Abweichung in Zeitschritten, je Richtung.
	// Ein Schritt fängt Uhrabweichung und Tippzeit ab.
	TOTPSkew  = 1
	secretLen = 20 // 160 Bit, wie RFC 4226 empfiehlt
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret erzeugt ein zufälliges Geheimnis.
func NewTOTPSecret() ([]byte, error) {
	s := make([]byte, secretLen)
	_, err := rand.Read(s)
	return s, err
}

// SecretText ist das Geheimnis zum Abtippen, in Vierergruppen.
func SecretText(secret []byte) string {
	s := b32.EncodeToString(secret)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// OTPAuthURI ist der Inhalt des QR-Codes für Authenticator-Apps.
func OTPAuthURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Step ist der Zeitschritt zu t.
func Step(t time.Time) int64 { return t.Unix() / totpPeriod }

// code berechnet den Code für einen Zeitschritt (RFC 4226, Abschnitt 5.3).
func code(secret []byte, step int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// Code liefert den aktuellen Code; nur für Tests und Werkzeuge.
func Code(secret []byte, t time.Time) string { return code(secret, Step(t), totpDigits) }

// NormalizeCode entfernt Leerzeichen und Bindestriche aus einer Eingabe.
func NormalizeCode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

// LooksLikeTOTP meldet, ob die Eingabe ein TOTP-Code sein kann (6 Ziffern).
func LooksLikeTOTP(s string) bool {
	s = NormalizeCode(s)
	if len(s) != totpDigits {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// VerifyTOTP prüft input zur Zeit now. Ein Schritt bis einschließlich
// lastStep gilt als verbraucht, damit ein abgefangener Code nicht ein zweites
// Mal funktioniert. Geliefert wird der passende Schritt; der Aufrufer
// speichert ihn als neuen lastStep.
func VerifyTOTP(secret []byte, input string, now time.Time, lastStep int64) (int64, bool) {
	input = NormalizeCode(input)
	if !LooksLikeTOTP(input) {
		return 0, false
	}
	cur := Step(now)
	matched, found := int64(0), false
	// Alle Schritte im Fenster prüfen, ohne früh abzubrechen.
	for d := int64(-TOTPSkew); d <= TOTPSkew; d++ {
		s := cur + d
		if hmac.Equal([]byte(code(secret, s, totpDigits)), []byte(input)) && s > lastStep && !found {
			matched, found = s, true
		}
	}
	return matched, found
}
