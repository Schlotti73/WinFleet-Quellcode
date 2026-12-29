package repo

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
)

// Schlüsselpaar für die Guardian-Zertifikate eines Hyper-V-Hosts (I24).
// Der Agent verschlüsselt die exportierten Zertifikate mit dem öffentlichen
// Teil aus der Sicherungs-Policy. Der private Teil liegt nur mit dem
// Wiederherstellungscode verschlüsselt in keys/guardian.json; weder der
// Server noch repo.key können ihn öffnen.

const guardianPath = "keys/guardian.json"

// ErrNoGuardianKey: Das Repository hat noch kein Schlüsselpaar (eingerichtet
// vor I24); backup-repo guardian-key rüstet es nach.
var ErrNoGuardianKey = errors.New("Repository ohne Schlüssel für die Guardian-Zertifikate")

type guardianFile struct {
	Format  int    `json:"format"`
	Public  []byte `json:"public"` // X25519, 32 Byte
	Time    uint32 `json:"argon2_time"`
	Memory  uint32 `json:"argon2_memory_kib"`
	Threads uint8  `json:"argon2_threads"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Wrapped []byte `json:"wrapped"`
}

// aad bindet den verschlüsselten Teil an Repository und öffentlichen Teil.
func (f *guardianFile) aad(r *Repo) []byte {
	return append(append([]byte("WinFleet guardian v1 "), r.cfg.ID[:]...), f.Public...)
}

func (r *Repo) writeGuardian(code []byte) ([32]byte, error) {
	if _, err := os.Stat(r.path(guardianPath)); err == nil {
		return [32]byte{}, fmt.Errorf("%s gibt es schon", guardianPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return [32]byte{}, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return [32]byte{}, err
	}
	f := &guardianFile{Format: 1, Public: priv.PublicKey().Bytes(), Time: argonTime, Memory: argonMem, Threads: argonPar,
		Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(f.Salt); err != nil {
		return [32]byte{}, err
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return [32]byte{}, err
	}
	a, err := kekFor(code, guardianPath, f.Time, f.Memory, f.Threads, f.Salt)
	if err != nil {
		return [32]byte{}, err
	}
	f.Wrapped = a.Seal(nil, f.Nonce, priv.Bytes(), f.aad(r))
	if err := r.writeJSON(guardianPath, f); err != nil {
		return [32]byte{}, err
	}
	return [32]byte(f.Public), nil
}

func (r *Repo) readGuardian() (*guardianFile, error) {
	var f guardianFile
	if err := r.readJSON(guardianPath, &f); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoGuardianKey
		}
		return nil, err
	}
	if f.Format != 1 || len(f.Public) != 32 || len(f.Nonce) != 12 {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, guardianPath)
	}
	return &f, nil
}

// GuardianPublic liefert den öffentlichen Teil, ErrNoGuardianKey ohne
// Schlüsselpaar.
func (r *Repo) GuardianPublic() ([32]byte, error) {
	f, err := r.readGuardian()
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(f.Public), nil
}

// AddGuardianKey rüstet das Schlüsselpaar für ein Repository nach, das vor
// I24 eingerichtet wurde. Es prüft den Code vorher wie VerifyCode.
func (r *Repo) AddGuardianKey(code string) ([32]byte, error) {
	if err := r.VerifyCode(code); err != nil {
		return [32]byte{}, err
	}
	c, _ := parseCode(code)
	return r.writeGuardian(c)
}

// GuardianPrivate öffnet den privaten Teil mit dem Wiederherstellungscode,
// etwa in winfleet-restore (B6).
func (r *Repo) GuardianPrivate(code string) (*ecdh.PrivateKey, error) {
	c, err := parseCode(code)
	if err != nil {
		return nil, err
	}
	f, err := r.readGuardian()
	if err != nil {
		return nil, err
	}
	a, err := kekFor(c, guardianPath, f.Time, f.Memory, f.Threads, f.Salt)
	if err != nil {
		return nil, err
	}
	plain, err := a.Open(nil, f.Nonce, f.Wrapped, f.aad(r))
	if err != nil {
		return nil, ErrWrongCode
	}
	priv, err := ecdh.X25519().NewPrivateKey(plain)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, guardianPath)
	}
	if subtle.ConstantTimeCompare(priv.PublicKey().Bytes(), f.Public) != 1 {
		return nil, fmt.Errorf("%w: %s, öffentlicher Teil passt nicht", ErrCorrupt, guardianPath)
	}
	return priv, nil
}
