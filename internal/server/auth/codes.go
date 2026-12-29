package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"time"
)

// Wiederherstellungscodes: 10 Stück, je 10 Zeichen aus einem Alphabet ohne
// verwechselbare Zeichen (rund 49 Bit). Wegen der hohen Zufälligkeit reicht
// SHA-256 als Hash; Argon2id wäre hier nur langsamer.
const (
	RecoveryCodeCount = 10
	recoveryLen       = 10
	recoveryAlphabet  = "abcdefghjkmnpqrstuvwxyz23456789"
)

// NewRecoveryCodes erzeugt Codes in der Form xxxxx-xxxxx.
func NewRecoveryCodes() ([]string, error) {
	out := make([]string, RecoveryCodeCount)
	max := big.NewInt(int64(len(recoveryAlphabet)))
	for i := range out {
		var b strings.Builder
		for j := range recoveryLen {
			if j == recoveryLen/2 {
				b.WriteByte('-')
			}
			n, err := rand.Int(rand.Reader, max)
			if err != nil {
				return nil, err
			}
			b.WriteByte(recoveryAlphabet[n.Int64()])
		}
		out[i] = b.String()
	}
	return out, nil
}

// HashRecoveryCode normalisiert die Eingabe (Groß- und Kleinschreibung,
// Leerzeichen, Bindestriche) und hasht sie.
func HashRecoveryCode(code string) []byte {
	h := sha256.Sum256([]byte(strings.ToLower(NormalizeCode(code))))
	return h[:]
}

// NewToken liefert ein zufälliges Token für Sitzungen, CSRF und
// Einrichtungslinks (256 Bit, URL-tauglich).
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken ist der gespeicherte Wert eines Tokens.
func HashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

// Sperre nach Fehlversuchen: Ab FreeFailures Fehlversuchen in Folge wartet
// jeder weitere Versuch, zuerst eine Minute, dann jeweils doppelt so lange,
// höchstens MaxLockout. Für eine IP gelten großzügigere Werte, weil sich dort
// mehrere Konten treffen können.
const (
	FreeFailures   = 5
	FreeFailuresIP = 20
	MaxLockout     = time.Hour
)

// LockoutAfter liefert die Wartezeit nach failures Fehlversuchen in Folge.
func LockoutAfter(failures, free int) time.Duration {
	if failures < free {
		return 0
	}
	d := time.Minute
	for i := free; i < failures && d < MaxLockout; i++ {
		d *= 2
	}
	return min(d, MaxLockout)
}
