package protocol

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
)

// NewID erzeugt eine zufällige ID für Befehle und Agents (128 Bit, hex).
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand scheitert nur bei kaputtem System
	}
	return hex.EncodeToString(b[:])
}

// NewToken erzeugt ein Beitritts-Token (256 Bit, Base32 ohne Auffüllung).
func NewToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}
