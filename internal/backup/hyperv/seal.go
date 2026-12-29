package hyperv

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Guardian-Zertifikate (I24): Der Agent verschlüsselt sie mit dem
// öffentlichen Schlüssel aus der Sicherungs-Policy (X25519 mit
// Einmalschlüssel, HKDF-SHA-256, AES-256-GCM). Öffnen kann sie nur, wer den
// privaten Teil hat, und der liegt nur mit dem Wiederherstellungscode
// verschlüsselt im Repository.

// Certificate nennt ein enthaltenes Zertifikat, lesbar ohne Code.
type Certificate struct {
	Thumbprint string    `json:"thumbprint"`
	Subject    string    `json:"subject"`
	NotAfter   time.Time `json:"not_after"`
}

// Secret ist der geheime Teil: eine PFX-Datei und ihr Passwort. Er gehört nie
// ins Log und nie unverschlüsselt auf die Platte.
type Secret struct {
	PFX      []byte `json:"pfx"`
	Password string `json:"password"`
}

// Guardian ist der Inhalt von guardian.json.
type Guardian struct {
	Format       int           `json:"format"`
	Host         string        `json:"host"`
	Certificates []Certificate `json:"certificates"`
	Public       []byte        `json:"public"`    // Schlüssel, für den verschlüsselt ist
	Ephemeral    []byte        `json:"ephemeral"` // Einmalschlüssel
	Nonce        []byte        `json:"nonce"`
	Sealed       []byte        `json:"sealed"`
}

const (
	sealInfo  = "WinFleet guardian seal v1"
	maxCerts  = 64
	maxSealed = 1 << 19
)

// aad bindet die lesbaren Angaben an den verschlüsselten Teil.
func (g *Guardian) aad() ([]byte, error) {
	c := *g
	c.Sealed = nil
	return json.Marshal(&c)
}

func sealKey(shared, ephemeral, public []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, ephemeral...), public...), sealInfo, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal verschlüsselt s für den öffentlichen Schlüssel public.
func Seal(public []byte, host string, certs []Certificate, s Secret) (*Guardian, error) {
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, fmt.Errorf("Schlüssel für die Guardian-Zertifikate: %w", err)
	}
	if len(s.PFX) == 0 || len(certs) == 0 {
		return nil, errors.New("keine Guardian-Zertifikate")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, err
	}
	g := &Guardian{Format: 1, Host: host, Certificates: certs, Public: pub.Bytes(), Ephemeral: eph.PublicKey().Bytes(), Nonce: make([]byte, 12)}
	if _, err := rand.Read(g.Nonce); err != nil {
		return nil, err
	}
	a, err := sealKey(shared, g.Ephemeral, g.Public)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	ad, err := g.aad()
	if err != nil {
		return nil, err
	}
	g.Sealed = a.Seal(nil, g.Nonce, plain, ad)
	return g, g.Validate()
}

// Validate prüft Form und Grenzen.
func (g *Guardian) Validate() error {
	if g.Format != 1 {
		return fmt.Errorf("Guardian-Zertifikate im Format %d", g.Format)
	}
	if !text(g.Host, 256) || len(g.Certificates) == 0 || len(g.Certificates) > maxCerts ||
		len(g.Public) != 32 || len(g.Ephemeral) != 32 || len(g.Nonce) != 12 || len(g.Sealed) == 0 || len(g.Sealed) > maxSealed {
		return errors.New("Guardian-Zertifikate ungültig")
	}
	for _, c := range g.Certificates {
		if !text(c.Thumbprint, 128) || !text(c.Subject, 1024) {
			return errors.New("Guardian-Zertifikate ungültig")
		}
	}
	return nil
}

// Encode schreibt guardian.json.
func (g *Guardian) Encode() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(g, "", "  ")
}

// ParseGuardian liest guardian.json streng.
func ParseGuardian(b []byte) (*Guardian, error) {
	if len(b) > MaxFile {
		return nil, errors.New("Guardian-Zertifikate zu groß")
	}
	g := &Guardian{}
	if err := decodeStrict(b, g); err != nil {
		return nil, fmt.Errorf("Guardian-Zertifikate: %w", err)
	}
	return g, g.Validate()
}

// ErrSealed: Der Schlüssel passt nicht oder die Datei ist verändert.
var ErrSealed = errors.New("Guardian-Zertifikate lassen sich mit diesem Schlüssel nicht öffnen")

// Open entschlüsselt mit dem privaten Schlüssel (repo.GuardianPrivate).
func (g *Guardian) Open(priv *ecdh.PrivateKey) (Secret, error) {
	eph, err := ecdh.X25519().NewPublicKey(g.Ephemeral)
	if err != nil {
		return Secret{}, ErrSealed
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return Secret{}, ErrSealed
	}
	a, err := sealKey(shared, g.Ephemeral, priv.PublicKey().Bytes())
	if err != nil {
		return Secret{}, err
	}
	ad, err := g.aad()
	if err != nil {
		return Secret{}, err
	}
	plain, err := a.Open(nil, g.Nonce, g.Sealed, ad)
	if err != nil {
		return Secret{}, ErrSealed
	}
	var s Secret
	if err := decodeStrict(plain, &s); err != nil {
		return Secret{}, ErrSealed
	}
	return s, nil
}
