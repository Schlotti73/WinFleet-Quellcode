package repo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Key ist der Schlüssel des Repositorys (repo.key im Datenordner des
// Servers, I4). Aus ihm werden je Pack und je Stand eigene Schlüssel
// abgeleitet.
type Key [32]byte

// Bezeichnungen für HKDF. Salz ist die ID des Repositorys, dazu kommt die
// ID von Pack oder Stand. So hat jeder Pack einen eigenen Schlüssel, und die
// Nonce kann ein einfacher Zähler sein.
const (
	labelPack     = "WinFleet pack v1 "
	labelSnapshot = "WinFleet snapshot v1 "
	labelCheck    = "WinFleet key check v1"
)

type keyring struct {
	master Key
	repoID backup.ID
}

func (k *keyring) derive(label string) []byte {
	b, err := hkdf.Key(sha256.New, k.master[:], k.repoID[:], label, 32)
	if err != nil {
		panic(err) // nur bei unzulässiger Länge
	}
	return b
}

func (k *keyring) aead(label string, id backup.ID) cipher.AEAD {
	block, err := aes.NewCipher(k.derive(label + id.String()))
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

// check ist ein Prüfwert, an dem Open einen falschen Schlüssel erkennt. Er
// verrät nichts über den Schlüssel.
func (k *keyring) check() []byte { return k.derive(labelCheck)[:16] }

// counterNonce: 4 Byte null, dann der Zähler. Jeder Schlüssel gehört zu
// genau einem Pack oder Stand, also wiederholt sich keine Nonce.
func counterNonce(n uint64) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

// Wiederherstellungscode (S4, I10, I11): 160 Bit, geschrieben in Crockford-
// Base32 ohne verwechselbare Zeichen, in Gruppen zu 4.
const codeBytes = 20

var codeEnc = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

func formatCode(b []byte) string {
	s := codeEnc.EncodeToString(b)
	var out strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			out.WriteByte('-')
		}
		out.WriteString(s[i:min(i+4, len(s))])
	}
	return out.String()
}

// parseCode nimmt Klein- und Großbuchstaben, Bindestriche und Leerzeichen
// an; O gilt als 0, I und L als 1.
func parseCode(s string) ([]byte, error) {
	s = strings.ToUpper(s)
	s = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(s)
	b, err := codeEnc.DecodeString(s)
	if err != nil || len(b) != codeBytes {
		return nil, errors.New("Wiederherstellungscode hat nicht das richtige Format (32 Zeichen in Gruppen zu 4)")
	}
	return b, nil
}

// recoveryFile liegt als keys/recovery.json im Repository: der Schlüssel,
// verschlüsselt mit einem aus dem Code abgeleiteten Schlüssel.
type recoveryFile struct {
	Format  int    `json:"format"`
	Time    uint32 `json:"argon2_time"`
	Memory  uint32 `json:"argon2_memory_kib"`
	Threads uint8  `json:"argon2_threads"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Wrapped []byte `json:"wrapped"`
	Check   []byte `json:"check"`
}

// Der Code hat 160 Bit; Argon2id ist hier nur eine zweite Sicherung und
// darf moderat sein.
const (
	argonTime = 3
	argonMem  = 64 * 1024 // KiB
	argonPar  = 4
)

func kek(code []byte, f *recoveryFile) (cipher.AEAD, error) {
	return kekFor(code, recoveryPath, f.Time, f.Memory, f.Threads, f.Salt)
}

func kekFor(code []byte, file string, time, mem uint32, threads uint8, salt []byte) (cipher.AEAD, error) {
	if time == 0 || time > 20 || mem < 8*1024 || mem > 1<<20 || threads == 0 || len(salt) < 16 {
		return nil, fmt.Errorf("%w: unzulässige Argon2-Werte in %s", ErrCorrupt, file)
	}
	block, err := aes.NewCipher(argon2.IDKey(code, salt, time, mem, threads, 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wrapKey(k *keyring, code []byte) (*recoveryFile, error) {
	f := &recoveryFile{Format: 1, Time: argonTime, Memory: argonMem, Threads: argonPar,
		Salt: make([]byte, 16), Nonce: make([]byte, 12), Check: k.check()}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return nil, err
	}
	a, err := kek(code, f)
	if err != nil {
		return nil, err
	}
	f.Wrapped = a.Seal(nil, f.Nonce, k.master[:], k.repoID[:])
	return f, nil
}

func unwrapKey(f *recoveryFile, code []byte, repoID backup.ID) (Key, error) {
	a, err := kek(code, f)
	if err != nil {
		return Key{}, err
	}
	if len(f.Nonce) != a.NonceSize() {
		return Key{}, fmt.Errorf("%w: Nonce in keys/recovery.json", ErrCorrupt)
	}
	plain, err := a.Open(nil, f.Nonce, f.Wrapped, repoID[:])
	if err != nil || len(plain) != len(Key{}) {
		return Key{}, ErrWrongCode
	}
	return Key(plain), nil
}

func checkKey(f *recoveryFile, k *keyring) error {
	if subtle.ConstantTimeCompare(f.Check, k.check()) != 1 {
		return ErrWrongKey
	}
	return nil
}
