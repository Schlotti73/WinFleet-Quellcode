package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// fakeServer stellt bei jedem Poll denselben Befehl zu, wie es der echte
// Server nach verlorener Rückmeldung tut.
func fakeServer(t *testing.T, c protocol.Command) (*httptest.Server, *[]protocol.Ack, *sync.Mutex) {
	var mu sync.Mutex
	var acks []protocol.Ack
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.PathCommands, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(protocol.PollResponse{Commands: []protocol.Command{c}})
	})
	mux.HandleFunc("POST "+protocol.PathAck, func(w http.ResponseWriter, r *http.Request) {
		var a protocol.Ack
		json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		acks = append(acks, a)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	return ts, &acks, &mu
}

func identityFor(t *testing.T, ts *httptest.Server) *Identity {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	cert, _ := x509.ParseCertificate(der)
	return &Identity{ServerURL: ts.URL, AgentID: "x", Cert: cert, Key: key, CA: ts.Certificate()}
}

func TestDuplicateDeliveryRunsOnce(t *testing.T) {
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, time.Now(), time.Hour)
	ts, acks, mu := fakeServer(t, c)
	cl, err := New(identityFor(t, ts))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	runs := 0
	l := &Loop{Client: cl, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Inbox: NewMemoryInbox(func(protocol.Command, any) { runs++ })}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	l.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	if runs != 1 {
		t.Fatalf("Befehl %d-mal ausgeführt, erwartet 1", runs)
	}
	if len(*acks) < 2 {
		t.Fatalf("nur %d Zustellungen, Test ohne Aussage", len(*acks))
	}
	for _, a := range *acks {
		if a.Status != protocol.AckAccepted {
			t.Fatalf("Wiederholung bekam andere Antwort: %+v", a)
		}
	}
}

func TestPinnedCAOnly(t *testing.T) {
	// Ein Server mit fremdem Zertifikat wird abgewiesen, obwohl er
	// erreichbar ist.
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, time.Now(), time.Hour)
	ts, _, _ := fakeServer(t, c)
	other, _, _ := fakeServer(t, c)
	id := identityFor(t, ts)
	id.ServerURL = other.URL
	id.CA = identityFor(t, ts).Cert // irgendein anderes Zertifikat
	cl, _ := New(id)
	defer cl.Close()
	if _, err := cl.Poll(context.Background()); err == nil {
		t.Fatal("Server ohne gepinnte CA angenommen")
	}
}

func TestBackoffGrowsWithJitter(t *testing.T) {
	l := &Loop{MinBackoff: time.Second, MaxBackoff: time.Minute}
	for f, max := range map[int]time.Duration{1: time.Second, 3: 4 * time.Second, 20: time.Minute} {
		l.failures = f
		for range 50 {
			d := l.backoff()
			if d < max/2 || d > max {
				t.Fatalf("Fehler %d: Wartezeit %s außerhalb [%s, %s]", f, d, max/2, max)
			}
		}
	}
}

func TestCheckServerURL(t *testing.T) {
	ok := map[string]string{
		"https://winfleet.lan:8443": "https://winfleet.lan:8443",
		"https://winfleet.lan":      "https://winfleet.lan:8443",
		"https://10.0.0.1/":         "https://10.0.0.1:8443",
	}
	for in, want := range ok {
		u, err := CheckServerURL(in)
		if err != nil || u.String() != want {
			t.Errorf("%s: %v %v", in, u, err)
		}
	}
	for _, bad := range []string{"http://winfleet.lan", "https://u:p@winfleet.lan", "https://winfleet.lan/x", "https://winfleet.lan?x=1", "winfleet.lan"} {
		if _, err := CheckServerURL(bad); err == nil {
			t.Errorf("%s angenommen", bad)
		}
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	raw := "AB:CD:" + "00112233445566778899aabbccddeeff00112233445566778899aabbccdd"
	fp, err := NormalizeFingerprint(raw)
	if err != nil || len(fp) != 64 || fp[:4] != "abcd" {
		t.Fatalf("%q %v", fp, err)
	}
	if _, err := NormalizeFingerprint("abc"); err == nil {
		t.Fatal("kurzer Fingerabdruck angenommen")
	}
}

func TestIdentitySaveLoad(t *testing.T) {
	// Eine selbst signierte Identität: CA = eigenes Zertifikat.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "0123456789abcdef0123456789abcdef"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	cert, _ := x509.ParseCertificate(der)
	id := &Identity{ServerURL: "https://winfleet.lan:8443", AgentID: tmpl.Subject.CommonName, Cert: cert, Key: key, CA: cert}
	dir := t.TempDir()
	if err := id.Save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentID != id.AgentID || !got.Cert.Equal(id.Cert) {
		t.Fatal("Identität nach Laden verändert")
	}
}

type xorProtector struct{}

func (xorProtector) Protect(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x5a
	}
	return out, nil
}
func (p xorProtector) Unprotect(b []byte) ([]byte, error) { return p.Protect(b) }

func TestIdentityKeyProtected(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "0123456789abcdef0123456789abcdef"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	cert, _ := x509.ParseCertificate(der)
	id := &Identity{ServerURL: "https://winfleet.lan:8443", AgentID: tmpl.Subject.CommonName, Cert: cert, Key: key, CA: cert}
	dir := t.TempDir()
	id.Save(dir) // erst ungeschützt, dann geschützt: Klartext muss verschwinden
	if err := id.SaveWith(dir, xorProtector{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileKey)); err == nil {
		t.Fatal("Klartext-Schlüssel liegt neben dem geschützten")
	}
	b, _ := os.ReadFile(filepath.Join(dir, fileKeySealed))
	if bytes.Contains(b, []byte("PRIVATE KEY")) {
		t.Fatal("Schlüssel nicht geschützt")
	}
	if _, err := LoadIdentityWith(dir, xorProtector{}); err != nil {
		t.Fatal(err)
	}
}
