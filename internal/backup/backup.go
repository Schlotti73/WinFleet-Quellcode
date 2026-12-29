// Package backup enthält die gemeinsamen Typen der Datensicherung.
//
// Die Teile darunter:
//
//   - chunker: FastCDC, zerlegt Dateien in Chunks (Agent und Server)
//   - manifest: Format eines Stands, Pfade entfernen (Agent und Server)
//   - repo: Repository auf F:, Packs, Stände und Index (nur Server)
//
// Planung: .docs/Datensicherung-Plan.md, Meilenstein B1.
package backup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Hash ist der SHA-256 eines Chunks im Klartext. Er dient als Kennung im
// Repository und beim Abgleich mit dem Agent.
type Hash [32]byte

// Sum berechnet den Hash eines Chunks.
func Sum(b []byte) Hash { return sha256.Sum256(b) }

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// MarshalText schreibt den Hash als 64 Hex-Zeichen.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText liest 64 Hex-Zeichen in Kleinbuchstaben.
func (h *Hash) UnmarshalText(b []byte) error {
	v, err := ParseHash(string(b))
	if err != nil {
		return err
	}
	*h = v
	return nil
}

// ParseHash liest 64 Hex-Zeichen in Kleinbuchstaben.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if err := parseHex(h[:], s); err != nil {
		return Hash{}, fmt.Errorf("Hash %q: %w", s, err)
	}
	return h, nil
}

// ID kennzeichnet Repository, Pack und Stand. Sie wird zufällig erzeugt und
// als 32 Hex-Zeichen geschrieben, so wie die Stand-ID in backup.restore (S8).
type ID [16]byte

// NewID erzeugt eine zufällige ID.
func NewID() (ID, error) {
	var id ID
	_, err := rand.Read(id[:])
	return id, err
}

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// IsZero meldet eine nicht gesetzte ID.
func (id ID) IsZero() bool { return id == ID{} }

// MarshalText schreibt die ID als 32 Hex-Zeichen.
func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

// UnmarshalText liest 32 Hex-Zeichen in Kleinbuchstaben.
func (id *ID) UnmarshalText(b []byte) error {
	v, err := ParseID(string(b))
	if err != nil {
		return err
	}
	*id = v
	return nil
}

// ParseID liest 32 Hex-Zeichen in Kleinbuchstaben.
func ParseID(s string) (ID, error) {
	var id ID
	if err := parseHex(id[:], s); err != nil {
		return ID{}, fmt.Errorf("ID %q: %w", s, err)
	}
	return id, nil
}

// parseHex nimmt nur Kleinbuchstaben an, damit jede Kennung genau eine
// Schreibweise hat.
func parseHex(dst []byte, s string) error {
	if len(s) != 2*len(dst) {
		return fmt.Errorf("muss %d Hex-Zeichen haben", 2*len(dst))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return fmt.Errorf("nur 0-9 und a-f erlaubt")
		}
	}
	_, err := hex.Decode(dst, []byte(s))
	return err
}
