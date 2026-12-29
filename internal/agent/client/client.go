package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// ErrRevoked heißt: Der Server weist dieses Zertifikat ab. Der Agent muss neu
// beitreten.
var ErrRevoked = errors.New("Zertifikat vom Server gesperrt oder unbekannt")

// APIError ist eine Fehlerantwort des Servers.
type APIError struct {
	Status int
	protocol.APIError
	// RetryAfter ist der Wert des Kopfs Retry-After in Sekunden, 0 ohne.
	RetryAfter int
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Server antwortet %d %s: %s", e.Status, e.Code, e.Message)
}

// CheckServerURL prüft die Adresse aus dem Setup: nur https, Host und Port,
// kein Pfad.
func CheckServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("Server-Adresse muss die Form https://host:port haben")
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "8443")
	}
	u.Path = ""
	return u, nil
}

// EnrollParams sind die Angaben für den Beitritt.
type EnrollParams struct {
	ServerURL     string
	CAFingerprint string
	Token         string
	Hostname      string
	OS            protocol.OSInfo
	Version       string
}

// Enroll tritt dem Server bei. Der Agent erzeugt sein Schlüsselpaar selbst und
// prüft die CA des Servers gegen den Fingerabdruck, bevor er das Token sendet.
func Enroll(ctx context.Context, p EnrollParams) (*Identity, error) {
	u, err := CheckServerURL(p.ServerURL)
	if err != nil {
		return nil, err
	}
	fp, err := NormalizeFingerprint(p.CAFingerprint)
	if err != nil {
		return nil, err
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	csr, err := newCSR(key)
	if err != nil {
		return nil, err
	}
	req := protocol.EnrollRequest{Token: p.Token, CSR: csr, Hostname: p.Hostname, OS: p.OS, Version: p.Version}
	if err := req.Validate(); err != nil {
		return nil, err
	}

	var pinned *x509.Certificate
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: u.Hostname(),
		// Die übliche Prüfung gegen den Systemspeicher ist abgeschaltet und
		// wird in VerifyConnection durch die Prüfung gegen den Fingerabdruck
		// ersetzt. Ohne passende CA bricht der Handshake ab, bevor das Token
		// gesendet wird.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			ca, err := verifyPinned(cs, fp)
			if err != nil {
				return err
			}
			pinned = ca
			return nil
		},
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: true}}
	defer hc.CloseIdleConnections()

	var resp protocol.EnrollResponse
	if err := doJSON(ctx, hc, http.MethodPost, u.String()+protocol.PathEnroll, req, &resp); err != nil {
		return nil, err
	}
	if pinned == nil || !bytes.Equal(resp.CA, pinned.Raw) {
		return nil, errors.New("Server liefert eine andere CA als die geprüfte")
	}
	cert, err := x509.ParseCertificate(resp.Certificate)
	if err != nil {
		return nil, fmt.Errorf("Zertifikat vom Server unlesbar: %w", err)
	}
	id := &Identity{ServerURL: u.String(), AgentID: resp.AgentID, Cert: cert, Key: key, CA: pinned}
	if !protocol.ValidAgentID(resp.AgentID) {
		return nil, errors.New("Server liefert ungültige Agent-ID")
	}
	if err := id.check(); err != nil {
		return nil, err
	}
	return id, nil
}

func verifyPinned(cs tls.ConnectionState, fp string) (*x509.Certificate, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("Server sendet kein Zertifikat")
	}
	var ca *x509.Certificate
	for _, c := range cs.PeerCertificates[1:] {
		if c.IsCA && Fingerprint(c.Raw) == fp {
			ca = c
			break
		}
	}
	if ca == nil {
		return nil, errors.New("CA des Servers passt nicht zum Fingerabdruck aus dem Setup")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   cs.ServerName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("Serverzertifikat nicht von der gepinnten CA: %w", err)
	}
	return ca, nil
}

// Client spricht mit gepinnter CA und Client-Zertifikat mit dem Server.
type Client struct {
	mu   sync.Mutex
	id   *Identity
	base string
	hc   *http.Client
}

// New baut einen Client für die Identität.
func New(id *Identity) (*Client, error) {
	u, err := CheckServerURL(id.ServerURL)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(id.CA)
	c := &Client{id: id, base: u.String()}
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: u.Hostname(),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			cert := c.id.tlsCert()
			return &cert, nil
		},
	}
	c.hc = &http.Client{Transport: &http.Transport{
		TLSClientConfig:     tlsConf,
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}}
	return c, nil
}

// Identity liefert die aktuelle Identität.
func (c *Client) Identity() *Identity {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.id
}

// Close schließt offene Verbindungen.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

func (c *Client) do(ctx context.Context, timeout time.Duration, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return c.wrap(doJSON(ctx, c.hc, method, c.base+path, body, out))
}

// wrap macht aus einer Sperre ErrRevoked.
func (c *Client) wrap(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden && (ae.Code == "revoked" || ae.Code == "unknown_certificate") {
		return fmt.Errorf("%w: %s", ErrRevoked, ae.Message)
	}
	return err
}

// Heartbeat meldet den Zustand und liefert die Serverzeit.
func (c *Client) Heartbeat(ctx context.Context, h protocol.Heartbeat) (protocol.HeartbeatResponse, error) {
	var r protocol.HeartbeatResponse
	err := c.do(ctx, 30*time.Second, http.MethodPost, protocol.PathHeartbeat, h, &r)
	return r, err
}

// Poll wartet bis zur Haltezeit des Servers auf Befehle. Die Befehle sind
// noch nicht validiert.
func (c *Client) Poll(ctx context.Context) (protocol.PollResponse, error) {
	var r protocol.PollResponse
	err := c.do(ctx, protocol.PollHold+30*time.Second, http.MethodGet, protocol.PathCommands, nil, &r)
	return r, err
}

// Policy holt die aufgelöste Policy. Geprüft wird sie vom Aufrufer.
func (c *Client) Policy(ctx context.Context) (protocol.Policy, error) {
	var p protocol.Policy
	err := c.do(ctx, 30*time.Second, http.MethodGet, protocol.PathPolicy, nil, &p)
	return p, err
}

// BackupPolicy holt die Sicherungs-Policy (I5). Ist die Sicherung für den
// PC aus, antwortet der Server mit 404 und backup_off (IsBackupOff).
// Geprüft wird sie vom Aufrufer.
func (c *Client) BackupPolicy(ctx context.Context) (protocol.BackupPolicy, error) {
	var p protocol.BackupPolicy
	err := c.do(ctx, 30*time.Second, http.MethodGet, protocol.PathBackupPolicy, nil, &p)
	return p, err
}

// IsBackupOff meldet die Antwort „Sicherung für diesen PC aus“.
func IsBackupOff(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound && ae.Code == "backup_off"
}

// Ack meldet den Zustand eines Befehls.
func (c *Client) Ack(ctx context.Context, a protocol.Ack) error {
	return c.do(ctx, 30*time.Second, http.MethodPost, protocol.PathAck, a, nil)
}

// Result liefert ein Ergebnis aus dem Spool.
func (c *Client) Result(ctx context.Context, r protocol.Result) error {
	return c.do(ctx, 60*time.Second, http.MethodPost, protocol.PathResult, r, nil)
}

// Inventory liefert den aktuellen Inventarstand.
func (c *Client) Inventory(ctx context.Context, inv protocol.Inventory) error {
	return c.do(ctx, 60*time.Second, http.MethodPost, protocol.PathInventory, inv, nil)
}

// UpdateStatus schickt den Stand der Suche nach Windows-Updates (E34).
func (c *Client) UpdateStatus(ctx context.Context, st protocol.UpdateStatus) error {
	return c.do(ctx, 30*time.Second, http.MethodPost, protocol.PathUpdates, st, nil)
}

// AutoUpdate schickt den Zustand der automatischen Installation (E36).
func (c *Client) AutoUpdate(ctx context.Context, st protocol.AutoUpdateStatus) error {
	return c.do(ctx, 30*time.Second, http.MethodPost, protocol.PathAutoUpdate, st, nil)
}

// Progress schickt eine Fortschrittsmeldung für die Live-Anzeige.
func (c *Client) Progress(ctx context.Context, p protocol.Progress) error {
	return c.do(ctx, 10*time.Second, http.MethodPost, protocol.PathProgress, p, nil)
}

// ReleaseManifest holt das signierte Manifest eines Agent-Releases oder
// Laufzeitpakets. Geprüft wird es vom Aufrufer.
func (c *Client) ReleaseManifest(ctx context.Context, kind, version string) (release.Envelope, error) {
	var e release.Envelope
	if err := releasePath(kind, version); err != nil {
		return e, err
	}
	err := c.do(ctx, 30*time.Second, http.MethodGet, protocol.PathRelease+"/"+kind+"/"+version, nil, &e)
	return e, err
}

// KeyChanges holt die Schlüsselwechsel (E27). Ein älterer Server ohne den
// Pfad liefert 404; das heißt: keine Wechsel.
func (c *Client) KeyChanges(ctx context.Context) ([]release.Envelope, error) {
	var l release.KeyChangeList
	err := c.do(ctx, 30*time.Second, http.MethodGet, protocol.PathKeyChanges, nil, &l)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	return l.Changes, err
}

// DownloadRelease lädt die Datei eines Releases nach dst. Mehr als max Byte
// werden nicht gelesen. Die Prüfsumme prüft der Aufrufer.
func (c *Client) DownloadRelease(ctx context.Context, kind, version, dst string, max int64) error {
	if err := releasePath(kind, version); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+protocol.PathRelease+"/"+kind+"/"+version+"/file", nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.wrap(apiError(resp))
	}
	if resp.ContentLength > max {
		return fmt.Errorf("Datei größer als erwartet (%d Byte)", resp.ContentLength)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > max {
		err = fmt.Errorf("Datei größer als erwartet (über %d Byte)", max)
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

func releasePath(kind, version string) error {
	if (kind != release.KindAgent && kind != release.KindRuntime) || !protocol.ValidVersion(version) {
		return errors.New("Release: Art oder Version ungültig")
	}
	return nil
}

// Renew holt ein neues Zertifikat mit neuem Schlüssel. Die neue Identität
// wird erst nach erfolgreichem Speichern (save) aktiv, damit ein Abbruch den
// Agent nicht aussperrt: Das alte Zertifikat bleibt gültig, bis das neue
// genutzt wird.
func (c *Client) Renew(ctx context.Context, save func(*Identity) error) error {
	key, err := newKey()
	if err != nil {
		return err
	}
	csr, err := newCSR(key)
	if err != nil {
		return err
	}
	var r protocol.RenewResponse
	if err := c.do(ctx, 30*time.Second, http.MethodPost, protocol.PathRenew, protocol.RenewRequest{CSR: csr}, &r); err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(r.Certificate)
	if err != nil {
		return err
	}
	old := c.Identity()
	next := &Identity{ServerURL: old.ServerURL, AgentID: old.AgentID, Cert: cert, Key: key, CA: old.CA}
	if err := next.check(); err != nil {
		return err
	}
	if err := save(next); err != nil {
		return err
	}
	c.mu.Lock()
	c.id = next
	c.mu.Unlock()
	c.hc.CloseIdleConnections() // neue Verbindungen nutzen das neue Zertifikat
	return nil
}

func doJSON(ctx context.Context, hc *http.Client, method, url string, body, out any) error {
	var rd io.Reader
	ctype := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd, ctype = bytes.NewReader(b), "application/json"
	}
	return doRequest(ctx, hc, method, url, ctype, rd, out)
}

// apiError liest die Fehlerantwort des Servers.
func apiError(resp *http.Response) *APIError {
	ae := &APIError{Status: resp.StatusCode}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ae.APIError)
	if v, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && v > 0 && v <= 24*3600 {
		ae.RetryAfter = v
	}
	return ae
}

func doRequest(ctx context.Context, hc *http.Client, method, url, ctype string, rd io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	lr := io.LimitReader(resp.Body, 1<<20)
	if resp.StatusCode >= 300 {
		return apiError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		io.Copy(io.Discard, lr)
		return nil
	}
	// Antworten des Servers werden genauso streng gelesen wie Anfragen.
	return protocol.DecodeStrict(lr, out)
}
