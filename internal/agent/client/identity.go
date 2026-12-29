// Package client ist die Verbindung des Agents zum Server: Beitritt,
// mTLS mit gepinnter CA, Heartbeat, Long-Polling, Rückmeldungen und
// Erneuerung des Zertifikats.
//
// Der Agent nutzt nie den Windows-Zertifikatsspeicher, sondern nur die CA,
// deren Fingerabdruck er beim Setup bekommen hat.
package client

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Identity ist alles, was der Agent nach dem Beitritt kennt.
type Identity struct {
	ServerURL string
	AgentID   string
	Cert      *x509.Certificate
	Key       crypto.Signer
	CA        *x509.Certificate
}

// Fingerprint ist der SHA-256 eines DER-Zertifikats in Hex.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// NormalizeFingerprint entfernt Doppelpunkte und Leerzeichen und prüft die
// Länge, damit ein vom Admin kopierter Wert in jeder Schreibweise passt.
func NormalizeFingerprint(fp string) (string, error) {
	fp = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(fp))
	if len(fp) != 64 {
		return "", errors.New("CA-Fingerabdruck muss 64 Hex-Zeichen (SHA-256) haben")
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return "", errors.New("CA-Fingerabdruck ist kein Hex")
	}
	return fp, nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func newCSR(key crypto.Signer) ([]byte, error) {
	// Der Name im Antrag ist bedeutungslos; der Server setzt ihn selbst.
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "winfleet-agent"}}, key)
}

func (id *Identity) tlsCert() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{id.Cert.Raw}, PrivateKey: id.Key, Leaf: id.Cert}
}

// Dateien im Datenordner. Der Schutz des Ordners (nur SYSTEM und
// Administratoren) kommt in M2 mit dem Dienst.
const (
	fileConfig    = "agent.json"
	fileCert      = "agent.pem"
	fileKey       = "agent.key"
	fileKeySealed = "agent.key.dpapi"
	fileCA        = "ca.pem"
)

// KeyProtector verschlüsselt den privaten Schlüssel auf der Platte (im Dienst
// DPAPI im Maschinenkontext).
type KeyProtector interface {
	Protect([]byte) ([]byte, error)
	Unprotect([]byte) ([]byte, error)
}

type config struct {
	ServerURL string `json:"server_url"`
	AgentID   string `json:"agent_id"`
}

// Save schreibt die Identität ohne Schlüsselschutz (Tests, Konsolenmodus).
func (id *Identity) Save(dir string) error { return id.SaveWith(dir, nil) }

// SaveWith schreibt die Identität nach dir; mit kp wird der Schlüssel
// verschlüsselt abgelegt. Schlüssel und Zertifikat werden atomar ersetzt,
// damit ein Abbruch keinen halben Stand hinterlässt.
func (id *Identity) SaveWith(dir string, kp KeyProtector) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		return err
	}
	keyName, keyData := fileKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if kp != nil {
		sealed, err := kp.Protect(keyData)
		if err != nil {
			return fmt.Errorf("Schlüssel schützen: %w", err)
		}
		keyName, keyData = fileKeySealed, sealed
	}
	cfg, _ := json.MarshalIndent(config{ServerURL: id.ServerURL, AgentID: id.AgentID}, "", "  ")
	files := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{fileCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.CA.Raw}), 0o644},
		{keyName, keyData, 0o600},
		{fileCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Cert.Raw}), 0o644},
		{fileConfig, cfg, 0o644},
	}
	for _, f := range files {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data, f.perm); err != nil {
			return err
		}
	}
	if kp != nil {
		os.Remove(filepath.Join(dir, fileKey)) // nie Klartext neben dem geschützten Schlüssel
	}
	return nil
}

// LoadIdentity liest eine Identität ohne Schlüsselschutz.
func LoadIdentity(dir string) (*Identity, error) { return LoadIdentityWith(dir, nil) }

// LoadIdentityWith liest die Identität aus dir und prüft, dass Schlüssel,
// Zertifikat und CA zusammenpassen.
func LoadIdentityWith(dir string, kp KeyProtector) (*Identity, error) {
	b, err := os.ReadFile(filepath.Join(dir, fileConfig))
	if err != nil {
		return nil, err
	}
	var cfg config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", fileConfig, err)
	}
	caCert, err := readCert(filepath.Join(dir, fileCA))
	if err != nil {
		return nil, err
	}
	cert, err := readCert(filepath.Join(dir, fileCert))
	if err != nil {
		return nil, err
	}
	var kb []byte
	if kp != nil {
		sealed, err := os.ReadFile(filepath.Join(dir, fileKeySealed))
		if err != nil {
			return nil, err
		}
		if kb, err = kp.Unprotect(sealed); err != nil {
			return nil, fmt.Errorf("Schlüssel entschlüsseln: %w", err)
		}
	} else if kb, err = os.ReadFile(filepath.Join(dir, fileKey)); err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(kb)
	if blk == nil {
		return nil, fmt.Errorf("%s: kein PEM", fileKey)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: Schlüsseltyp %T", fileKey, k)
	}
	id := &Identity{ServerURL: cfg.ServerURL, AgentID: cfg.AgentID, Cert: cert, Key: key, CA: caCert}
	if err := id.check(); err != nil {
		return nil, err
	}
	return id, nil
}

func (id *Identity) check() error {
	if pk, ok := id.Cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pk.Equal(id.Key.Public()) {
		return errors.New("Schlüssel passt nicht zum Zertifikat")
	}
	if err := id.Cert.CheckSignatureFrom(id.CA); err != nil {
		return fmt.Errorf("Zertifikat nicht von der gepinnten CA: %w", err)
	}
	if id.Cert.Subject.CommonName != id.AgentID {
		return errors.New("Agent-ID passt nicht zum Zertifikat")
	}
	return nil
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: kein PEM-Zertifikat", path)
	}
	return x509.ParseCertificate(blk.Bytes)
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
