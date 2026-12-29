// Package ca ist die eigene Zertifizierungsstelle des Servers. Sie stellt das
// Serverzertifikat für Port 8443 und die Client-Zertifikate der Agents aus.
//
// Der CA-Schlüssel liegt als Datei neben der Datenbank und gehört zur
// Sicherung. Er ist nie über das Webinterface abrufbar.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	caCertFile     = "ca.pem"
	caKeyFile      = "ca.key"
	serverCertFile = "server.pem"
	serverKeyFile  = "server.key"

	caLifetime   = 10 * 365 * 24 * time.Hour
	certLifetime = 365 * 24 * time.Hour
	// RenewBefore ist die Restlaufzeit, ab der Zertifikate erneuert werden.
	RenewBefore = 30 * 24 * time.Hour
	// Spielraum gegen leicht abweichende Uhren.
	backdate = 5 * time.Minute
)

// CA hält Zertifikat und Schlüssel der Zertifizierungsstelle.
type CA struct {
	Cert *x509.Certificate
	key  crypto.Signer
	dir  string
}

// LoadOrCreate lädt die CA aus dir oder legt sie beim ersten Start an.
func LoadOrCreate(dir string) (*CA, error) {
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)
	_, errC := os.Stat(certPath)
	_, errK := os.Stat(keyPath)
	switch {
	case errC == nil && errK == nil:
		return load(dir)
	case errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist):
		return create(dir)
	default:
		// Nur eine der beiden Dateien: nicht stillschweigend neu anlegen, sonst
		// wären alle Agents verwaist.
		return nil, fmt.Errorf("CA unvollständig in %s: %s und %s müssen beide vorhanden sein", dir, caCertFile, caKeyFile)
	}
}

func create(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "WinFleet CA", Organization: []string{"WinFleet"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := writeKey(filepath.Join(dir, caKeyFile), key); err != nil {
		return nil, err
	}
	if err := writeCert(filepath.Join(dir, caCertFile), der); err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: key, dir: dir}, nil
}

func load(dir string) (*CA, error) {
	cert, err := readCert(filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, err
	}
	key, err := readKey(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, err
	}
	if !publicKeyEqual(cert.PublicKey, key.Public()) {
		return nil, errors.New("CA-Schlüssel passt nicht zum CA-Zertifikat")
	}
	if !cert.IsCA {
		return nil, errors.New("ca.pem ist kein CA-Zertifikat")
	}
	return &CA{Cert: cert, key: key, dir: dir}, nil
}

// Fingerprint ist der SHA-256 des CA-Zertifikats (DER) in Hex. Das Setup
// bekommt ihn mit, damit der Agent die CA vor dem ersten Kontakt prüfen kann.
func (c *CA) Fingerprint() string { return Fingerprint(c.Cert.Raw) }

// Fingerprint berechnet den Fingerabdruck eines DER-Zertifikats.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

// Pool liefert einen Zertifikatspool, der nur diese CA enthält.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Cert)
	return p
}

// SignAgent stellt ein Client-Zertifikat für den Agent agentID aus. Aus dem
// Antrag wird nur der öffentliche Schlüssel übernommen; Name, Laufzeit und
// Verwendung legt der Server fest.
func (c *CA) SignAgent(csrDER []byte, agentID string, now time.Time) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("Zertifikatsantrag unlesbar: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("Signatur des Zertifikatsantrags ungültig: %w", err)
	}
	if err := checkAgentKey(csr.PublicKey); err != nil {
		return nil, err
	}
	notAfter := now.Add(certLifetime)
	if notAfter.After(c.Cert.NotAfter) {
		notAfter = c.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: agentID, Organization: []string{"WinFleet agent"}},
		NotBefore:    now.Add(-backdate),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func checkAgentKey(pub any) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return errors.New("Agent-Schlüssel: nur ECDSA P-256 oder P-384")
		}
		return nil
	default:
		return fmt.Errorf("Agent-Schlüssel: Typ %T nicht zugelassen", pub)
	}
}

// ServerCert liefert das TLS-Zertifikat für den Agent-Port. Es wird neu
// ausgestellt, wenn es fehlt, bald abläuft oder die Namen sich geändert haben.
// Rückgabe: Zertifikatskette (Server, CA) als DER und Schlüssel.
func (c *CA) ServerCert(names []string, now time.Time) ([][]byte, crypto.Signer, error) {
	certPath := filepath.Join(c.dir, serverCertFile)
	keyPath := filepath.Join(c.dir, serverKeyFile)
	if cert, err := readCert(certPath); err == nil {
		if key, err := readKey(keyPath); err == nil &&
			publicKeyEqual(cert.PublicKey, key.Public()) &&
			cert.CheckSignatureFrom(c.Cert) == nil &&
			cert.NotAfter.Sub(now) > RenewBefore &&
			sameNames(cert, names) {
			return [][]byte{cert.Raw, c.Cert.Raw}, key, nil
		}
	}
	if len(names) == 0 {
		return nil, nil, errors.New("Serverzertifikat: mindestens ein Name oder eine IP nötig")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{"WinFleet server"}},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(certLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, key.Public(), c.key)
	if err != nil {
		return nil, nil, err
	}
	if err := writeKey(keyPath, key); err != nil {
		return nil, nil, err
	}
	if err := writeCert(certPath, der); err != nil {
		return nil, nil, err
	}
	return [][]byte{der, c.Cert.Raw}, key, nil
}

func sameNames(cert *x509.Certificate, names []string) bool {
	have := slices.Clone(cert.DNSNames)
	for _, ip := range cert.IPAddresses {
		have = append(have, ip.String())
	}
	want := make([]string, 0, len(names))
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			n = ip.String()
		}
		want = append(want, strings.ToLower(n))
	}
	for i := range have {
		have[i] = strings.ToLower(have[i])
	}
	slices.Sort(have)
	slices.Sort(want)
	return slices.Equal(have, want)
}

// SerialHex gibt die Seriennummer als Hex aus, so wie sie in der Datenbank
// steht.
func SerialHex(cert *x509.Certificate) string { return cert.SerialNumber.Text(16) }

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1)) // nie 0
}

func publicKeyEqual(a, b crypto.PublicKey) bool {
	ea, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ea.Equal(b)
}

// Dateien

func writeCert(path string, der []byte) error {
	return writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeKey(path string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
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

func readKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: kein PEM-Schlüssel", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: Schlüsseltyp %T", path, k)
	}
	return s, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Unter Windows setzt Chmod nur das Schreibschutz-Attribut; der Schutz des
	// Ordners kommt dort über die Rechte des Datenverzeichnisses.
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
