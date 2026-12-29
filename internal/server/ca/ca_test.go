package ca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func csr(t *testing.T, key any, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: []string{"evil.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCreateAndReload(t *testing.T) {
	dir := t.TempDir()
	c1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c1.Fingerprint() != c2.Fingerprint() {
		t.Fatal("CA wurde beim zweiten Start neu angelegt")
	}
}

func TestIncompleteCARefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, caKeyFile))
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("CA ohne Schlüssel wurde neu angelegt statt abzubrechen")
	}
}

func TestSignAgent(t *testing.T) {
	c, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	cert, err := c.SignAgent(csr(t, key, "admin"), "0123456789abcdef0123456789abcdef", now)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "0123456789abcdef0123456789abcdef" {
		t.Errorf("CN aus dem Antrag übernommen: %q", cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != 0 || cert.IsCA {
		t.Error("Namen oder CA-Flag aus dem Antrag übernommen")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: c.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("Client-Zertifikat nicht gültig: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: c.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("Agent-Zertifikat taugt als Serverzertifikat")
	}
	if d := cert.NotAfter.Sub(now); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Errorf("Laufzeit %s", d)
	}
}

func TestSignAgentRejectsBadCSR(t *testing.T) {
	c, _ := LoadOrCreate(t.TempDir())
	now := time.Now()
	if _, err := c.SignAgent([]byte("kaputt"), "x", now); err == nil {
		t.Error("kaputter Antrag angenommen")
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := c.SignAgent(csr(t, edKey, "x"), "x", now); err == nil {
		t.Error("Ed25519-Schlüssel angenommen")
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := c.SignAgent(csr(t, rsaKey, "x"), "x", now); err == nil {
		t.Error("RSA-Schlüssel angenommen")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := csr(t, key, "x")
	der[len(der)-3] ^= 0xff // Signatur beschädigen
	if _, err := c.SignAgent(der, "x", now); err == nil {
		t.Error("Antrag mit falscher Signatur angenommen")
	}
}

func TestServerCertReuseAndRenew(t *testing.T) {
	c, _ := LoadOrCreate(t.TempDir())
	now := time.Now()
	chain1, _, err := c.ServerCert([]string{"winfleet.lan", "192.168.1.10"}, now)
	if err != nil {
		t.Fatal(err)
	}
	chain2, _, _ := c.ServerCert([]string{"192.168.1.10", "WINFLEET.lan"}, now)
	if string(chain1[0]) != string(chain2[0]) {
		t.Error("Serverzertifikat ohne Grund neu ausgestellt")
	}
	chain3, _, _ := c.ServerCert([]string{"winfleet.lan"}, now)
	if string(chain1[0]) == string(chain3[0]) {
		t.Error("geänderte Namen führen nicht zu neuem Zertifikat")
	}
	chain4, _, _ := c.ServerCert([]string{"winfleet.lan"}, now.Add(certLifetime-RenewBefore+time.Hour))
	if string(chain3[0]) == string(chain4[0]) {
		t.Error("bald ablaufendes Zertifikat nicht erneuert")
	}
	leaf, _ := x509.ParseCertificate(chain4[0])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.Pool(), DNSName: "winfleet.lan", CurrentTime: now.Add(certLifetime - RenewBefore + 2*time.Hour)}); err != nil {
		t.Fatal(err)
	}
}
