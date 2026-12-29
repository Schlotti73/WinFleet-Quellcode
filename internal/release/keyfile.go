package release

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Schlüsseldatei .wfkey (E25): der private Release-Schlüssel, mit einem
// Passwort verschlüsselt.
//
//	Kopf (85 Byte): "WFKEY" 0x00, Formatversion 1, 0x00,
//	                Argon2id: Durchläufe uint32, Speicher in KiB uint32, Threads uint8,
//	                Salz 16 Byte, Nonce 12 Byte, öffentlicher Schlüssel 32 Byte
//	Rest (48 Byte): AES-256-GCM über den Seed (32 Byte) mit dem Kopf als
//	                zusätzlichen Daten
//
// Der öffentliche Schlüssel steht lesbar im Kopf, damit ein falscher
// Schlüssel schon vor der Passworteingabe auffällt. Verändert jemand ihn,
// schlägt das Entschlüsseln fehl; nach dem Entschlüsseln wird außerdem
// geprüft, dass der Seed genau diesen öffentlichen Schlüssel ergibt.
const (
	keyMagic     = "WFKEY\x00\x01\x00"
	keySaltLen   = 16
	keyNonceLen  = 12
	keyHeaderLen = len(keyMagic) + 4 + 4 + 1 + keySaltLen + keyNonceLen + ed25519.PublicKeySize
	keyFileLen   = keyHeaderLen + ed25519.SeedSize + 16
	keyTime      = 4
	keyMem       = 256 * 1024 // KiB; Signieren ist selten, das darf dauern
	keyThreads   = 4
	keyMaxMem    = 2 << 20 // KiB; Grenze beim Lesen
	keyMaxTime   = 20
	// MinKeyPassLen ist die Mindestlänge des Passworts.
	MinKeyPassLen = 12
	// KeyFileExt ist die Endung der Schlüsseldatei.
	KeyFileExt = ".wfkey"
)

// ErrKeyPassword heißt: Passwort falsch oder Datei verändert. Beides lässt
// sich bei GCM nicht unterscheiden.
var ErrKeyPassword = errors.New("Schlüsseldatei lässt sich nicht entschlüsseln: Passwort falsch oder Datei verändert")

// ErrKeyPEM heißt: Die Datei ist der alte, unverschlüsselte Schlüssel.
var ErrKeyPEM = errors.New("unverschlüsselter Schlüssel (PEM) wird nicht mehr angenommen; erst mit „protect“ in eine .wfkey umstellen")

// CheckKeyPassword prüft die Mindestanforderungen an ein neues Passwort.
func CheckKeyPassword(pass []byte) error {
	if len([]rune(string(pass))) < MinKeyPassLen {
		return fmt.Errorf("Passwort zu kurz: mindestens %d Zeichen", MinKeyPassLen)
	}
	return nil
}

// EncryptKey verschlüsselt einen privaten Schlüssel mit pass.
func EncryptKey(sk ed25519.PrivateKey, pass []byte) ([]byte, error) {
	if len(sk) != ed25519.PrivateKeySize {
		return nil, errors.New("kein Ed25519-Schlüssel")
	}
	if err := CheckKeyPassword(pass); err != nil {
		return nil, err
	}
	h := make([]byte, 0, keyFileLen)
	h = append(h, keyMagic...)
	h = binary.BigEndian.AppendUint32(h, keyTime)
	h = binary.BigEndian.AppendUint32(h, keyMem)
	h = append(h, keyThreads)
	salt := make([]byte, keySaltLen+keyNonceLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	h = append(h, salt...)
	h = append(h, sk.Public().(ed25519.PublicKey)...)
	kh, err := parseKeyHeader(h)
	if err != nil {
		return nil, err
	}
	aead, err := kh.aead(pass)
	if err != nil {
		return nil, err
	}
	return aead.Seal(h, kh.nonce, sk.Seed(), h), nil
}

type keyHeader struct {
	time, mem   uint32
	threads     uint8
	salt, nonce []byte
	pub         ed25519.PublicKey
	raw         []byte
}

func parseKeyHeader(b []byte) (keyHeader, error) {
	if len(b) < keyHeaderLen || !bytes.Equal(b[:len(keyMagic)], []byte(keyMagic)) {
		if bytes.Contains(b, []byte("-----BEGIN")) {
			return keyHeader{}, ErrKeyPEM
		}
		return keyHeader{}, errors.New("keine WinFleet-Schlüsseldatei (.wfkey) oder unbekannte Formatversion")
	}
	p := b[len(keyMagic):keyHeaderLen]
	k := keyHeader{time: binary.BigEndian.Uint32(p), mem: binary.BigEndian.Uint32(p[4:]), threads: p[8], raw: b[:keyHeaderLen]}
	p = p[9:]
	k.salt, k.nonce, k.pub = p[:keySaltLen], p[keySaltLen:keySaltLen+keyNonceLen], ed25519.PublicKey(p[keySaltLen+keyNonceLen:])
	if k.time == 0 || k.time > keyMaxTime || k.mem < 8*1024 || k.mem > keyMaxMem || k.threads == 0 {
		return keyHeader{}, fmt.Errorf("Schlüsseldatei mit unzulässigen Argon2-Werten (%d, %d KiB, %d)", k.time, k.mem, k.threads)
	}
	return k, nil
}

func (k keyHeader) aead(pass []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(pass, k.salt, k.time, k.mem, k.threads, 32)
	defer clear(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// KeyFilePublic liest den öffentlichen Schlüssel aus dem Kopf, ohne Passwort.
// Er ist erst nach dem Entschlüsseln verbürgt; vorher dient er nur dazu, einen
// falschen Schlüssel früh zu melden.
func KeyFilePublic(b []byte) (ed25519.PublicKey, error) {
	k, err := parseKeyHeader(b)
	if err != nil {
		return nil, err
	}
	return append(ed25519.PublicKey(nil), k.pub...), nil
}

// DecryptKey entschlüsselt eine .wfkey. Der Aufrufer überschreibt den
// Schlüssel nach Gebrauch mit Wipe.
func DecryptKey(b, pass []byte) (ed25519.PrivateKey, error) {
	k, err := parseKeyHeader(b)
	if err != nil {
		return nil, err
	}
	if len(b) != keyFileLen {
		return nil, errors.New("Schlüsseldatei hat die falsche Länge")
	}
	aead, err := k.aead(pass)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, k.nonce, b[keyHeaderLen:], k.raw)
	if err != nil {
		return nil, ErrKeyPassword
	}
	defer clear(seed)
	sk := ed25519.NewKeyFromSeed(seed)
	if !sk.Public().(ed25519.PublicKey).Equal(k.pub) {
		Wipe(sk)
		return nil, ErrKeyPassword
	}
	return sk, nil
}

// Wipe überschreibt einen privaten Schlüssel im Speicher.
func Wipe(sk ed25519.PrivateKey) { clear(sk) }

// ReadKeyFile liest eine Schlüsseldatei mit Größengrenze.
func ReadKeyFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > 64<<10 {
		return nil, errors.New("Schlüsseldatei zu groß")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if _, err := KeyFilePublic(b); err != nil {
		return nil, err
	}
	return b, nil
}

// IsKeyFileName meldet, ob name eine .wfkey ist.
func IsKeyFileName(name string) bool { return strings.EqualFold(filepath.Ext(name), KeyFileExt) }
