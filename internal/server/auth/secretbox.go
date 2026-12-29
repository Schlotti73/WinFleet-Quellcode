package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// KeyFile ist der Name der Schlüsseldatei im Datenordner. Sie gehört zur
// Sicherung, liegt aber nicht in der Datenbank: Eine gestohlene
// Datenbanksicherung allein verrät die TOTP-Geheimnisse nicht.
const KeyFile = "totp.key"

const keyLen = 32

// Box verschlüsselt kleine Geheimnisse mit AES-256-GCM. Der Zusatz (aad)
// bindet einen Wert an seinen Zweck, etwa an die Konto-ID, damit sich
// verschlüsselte Werte nicht zwischen Konten vertauschen lassen.
type Box struct{ aead cipher.AEAD }

// LoadOrCreateKey liest den Schlüssel aus path oder legt ihn neu an.
func LoadOrCreateKey(path string) (*Box, error) {
	key, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		key = make([]byte, keyLen)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		// O_EXCL: Zwei gleichzeitig startende Server dürfen sich den
		// Schlüssel nicht gegenseitig überschreiben.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("TOTP-Schlüssel anlegen: %w", err)
		}
		if _, err := f.Write(key); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("TOTP-Schlüssel lesen: %w", err)
	}
	if len(key) != keyLen {
		return nil, fmt.Errorf("TOTP-Schlüssel %s hat %d statt %d Bytes", path, len(key), keyLen)
	}
	return NewBox(key)
}

// NewBox baut eine Box aus einem 32-Byte-Schlüssel.
func NewBox(key []byte) (*Box, error) {
	if len(key) != keyLen {
		return nil, errors.New("Schlüssel muss 32 Bytes haben")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal verschlüsselt plain; die Zufallszahl steht vorne.
func (b *Box) Seal(plain, aad []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, aad), nil
}

// Open entschlüsselt und prüft die Echtheit.
func (b *Box) Open(sealed, aad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n+b.aead.Overhead() {
		return nil, errors.New("verschlüsselter Wert zu kurz")
	}
	plain, err := b.aead.Open(nil, sealed[:n], sealed[n:], aad)
	if err != nil {
		return nil, errors.New("verschlüsselter Wert ungültig oder verändert")
	}
	return plain, nil
}
