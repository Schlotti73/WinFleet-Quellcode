package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/api"
	"github.com/Schlotti73/WinFleet/internal/server/ca"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

var cli = store.Actor{User: "cli"}

type env struct {
	t     *testing.T
	api   *api.Server
	store *store.Store
	ca    *ca.CA
	url   string
	clock *clock
}

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.offset += d
	c.mu.Unlock()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	c, err := ca.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(dir, "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(testWriter{t}, nil))
	}
	clk := &clock{}
	s := api.New(st, c, log)
	s.Now = clk.now
	s.PollHold = 2 * time.Second
	s.PollCheck = 100 * time.Millisecond
	chain, key, err := c.ServerCert([]string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = s.TLSConfig(chain, key)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return &env{t: t, api: s, store: st, ca: c, url: ts.URL, clock: clk}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func win11() protocol.OSInfo {
	return protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Edition: "Professional", Arch: "amd64"}
}

func (e *env) token() string {
	tok, _, err := e.store.CreateEnrollmentToken(context.Background(), cli, "test", store.DefaultTokenTTL, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *env) enrollParams(tok string) client.EnrollParams {
	return client.EnrollParams{ServerURL: e.url, CAFingerprint: e.ca.Fingerprint(), Token: tok,
		Hostname: "PC-01", OS: win11(), Version: "0.1.0"}
}

func (e *env) enroll() *client.Identity {
	e.t.Helper()
	id, err := client.Enroll(context.Background(), e.enrollParams(e.token()))
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

type received struct {
	cmd    protocol.Command
	params any
}

func (e *env) startLoop(id *client.Identity) (chan received, chan error, *client.Client) {
	e.t.Helper()
	c, err := client.New(id)
	if err != nil {
		e.t.Fatal(err)
	}
	got := make(chan received, 10)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	l := &client.Loop{
		Client: c,
		Inbox:  client.NewMemoryInbox(func(c protocol.Command, p any) { got <- received{c, p} }),
		State: func() protocol.Heartbeat {
			return protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: "0.1.0"}
		},
		SaveIdentity: func(*client.Identity) error { return nil },
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:          e.clock.now,
		MinBackoff:   50 * time.Millisecond,
		MaxBackoff:   200 * time.Millisecond,
	}
	go func() { done <- l.Run(ctx) }()
	e.t.Cleanup(func() { cancel(); <-done; c.Close() })
	return got, done, c
}

func waitJob(t *testing.T, st *store.Store, id, status string) store.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j, err := st.GetJob(context.Background(), id)
		if err == nil && j.Status == status {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("Auftrag %s: Status %q, erwartet %q (%v)", id, j.Status, status, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Abnahme M1, Teil 1: Ein Testagent tritt bei, empfängt einen Befehl und wird
// nach der Sperre sofort abgewiesen, auch über eine gerade gehaltene Anfrage.
func TestEnrollReceiveRevoke(t *testing.T) {
	e := newEnv(t)
	id := e.enroll()
	got, done, c := e.startLoop(id)

	a, err := e.store.GetAgent(context.Background(), id.AgentID)
	if err != nil || a.Hostname != "PC-01" || a.Status != store.StatusActive {
		t.Fatalf("Agent nicht angelegt: %+v %v", a, err)
	}

	jobID, err := e.api.Enqueue(context.Background(), cli, id.AgentID, protocol.CmdWingetUpgrade,
		protocol.PackageParams{ID: "Mozilla.Firefox"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.cmd.ID != jobID || r.params.(*protocol.PackageParams).ID != "Mozilla.Firefox" {
			t.Fatalf("falscher Befehl: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Befehl nicht empfangen (Long-Polling weckt nicht)")
	}
	waitJob(t, e.store, jobID, "accepted")

	// Die Schleife hält gerade eine Anfrage offen. Die Sperre muss sie sofort
	// beenden, nicht erst nach Ablauf der Haltezeit.
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	if err := e.api.Revoke(context.Background(), cli, id.AgentID, "Test"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, client.ErrRevoked) {
			t.Fatalf("Schleife endet mit %v, erwartet ErrRevoked", err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Sperre wirkte erst nach %s", d)
		}
		done <- err // für Cleanup
	case <-time.After(3 * time.Second):
		t.Fatal("gesperrter Agent nicht abgewiesen")
	}
	if _, err := c.Heartbeat(context.Background(), protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: "0.1.0"}); !errors.Is(err, client.ErrRevoked) {
		t.Fatalf("neue Anfrage nach Sperre: %v", err)
	}
}

// Abnahme M1, Teil 2: Ein ungültiger Befehl wird von beiden Seiten abgelehnt.
func TestInvalidCommandRejectedByBothSides(t *testing.T) {
	e := newEnv(t)
	id := e.enroll()

	// Server: nimmt ihn gar nicht erst an.
	if _, err := e.api.Enqueue(context.Background(), cli, id.AgentID, protocol.CmdWingetInstall,
		protocol.PackageParams{ID: "x; calc"}, time.Hour); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("Server nahm ungültigen Befehl an: %v", err)
	}
	if _, err := e.api.Enqueue(context.Background(), cli, id.AgentID, "shell.exec", nil, time.Hour); !errors.Is(err, protocol.ErrUnknownCommand) {
		t.Fatalf("Server nahm unbekannten Befehl an: %v", err)
	}
	// backup.restore nur mit aktiver Sicherung (E21), original dazu nur mit
	// dem Vermerk am PC (S8).
	for mode, want := range map[protocol.RestoreMode]error{protocol.RestoreFolder: api.ErrBackupOff, protocol.RestoreOriginal: api.ErrRestoreOriginal} {
		if _, err := e.api.Enqueue(context.Background(), cli, id.AgentID, protocol.CmdBackupRestore,
			protocol.BackupRestoreParams{Snapshot: strings.Repeat("a", 32), Entry: 1, Mode: mode}, time.Hour); !errors.Is(err, want) {
			t.Fatalf("backup.restore %s angenommen: %v", mode, err)
		}
	}

	// Agent: Ein manipulierter Server legt die Befehle direkt in die Datenbank.
	now := time.Now()
	bad := []protocol.Command{
		{ID: protocol.NewID(), Name: "shell.exec", Params: []byte(`{"cmd":"calc"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: protocol.NewID(), Name: protocol.CmdWingetInstall, Params: []byte(`{"id":"x; calc"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: protocol.NewID(), Name: protocol.CmdWingetUpgrade, Params: []byte(`{"id":"Mozilla.Firefox","override":"/S"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: protocol.NewID(), Name: protocol.CmdWUScan, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
	}
	for _, c := range bad {
		if err := e.store.InsertJobUncheckedForTest(context.Background(), id.AgentID, c); err != nil {
			t.Fatal(err)
		}
	}
	got, _, _ := e.startLoop(id)
	waitJob(t, e.store, bad[0].ID, "rejected")
	if j := waitJob(t, e.store, bad[1].ID, "rejected"); j.Error != protocol.ErrCodeInvalidParams {
		t.Errorf("Fehlercode %q", j.Error)
	}
	waitJob(t, e.store, bad[2].ID, "rejected")
	// Abgelaufene Aufträge stellt schon der Server nicht mehr zu.
	waitJob(t, e.store, bad[3].ID, "expired")
	select {
	case r := <-got:
		t.Fatalf("ungültiger Befehl an den Handler gelangt: %+v", r.cmd)
	case <-time.After(300 * time.Millisecond):
	}
	audit, _ := e.store.Audit(context.Background(), 50)
	n := 0
	for _, a := range audit {
		if a.Action == "job.rejected_by_agent" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d Ablehnungen im Audit-Log, erwartet 3", n)
	}
}

func TestEnrollWrongFingerprintKeepsToken(t *testing.T) {
	e := newEnv(t)
	tok := e.token()
	p := e.enrollParams(tok)
	p.CAFingerprint = strings.Repeat("ab", 32)
	if _, err := client.Enroll(context.Background(), p); err == nil {
		t.Fatal("Beitritt mit falschem CA-Fingerabdruck gelungen")
	}
	if _, err := client.Enroll(context.Background(), e.enrollParams(tok)); err != nil {
		t.Fatalf("Token nach abgebrochenem Beitritt verbraucht: %v", err)
	}
	if _, err := client.Enroll(context.Background(), e.enrollParams(tok)); err == nil {
		t.Fatal("Token zweimal nutzbar")
	}
}

func TestEnrollOnlyWindows11x64(t *testing.T) {
	e := newEnv(t)
	tok := e.token()
	for _, os := range []protocol.OSInfo{
		{Family: "windows", Version: "10.0.19045", Build: 19045, Arch: "amd64"},
		{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "arm64"},
		{Family: "linux", Version: "6.8", Build: 0, Arch: "amd64"},
	} {
		p := e.enrollParams(tok)
		p.OS = os
		_, err := client.Enroll(context.Background(), p)
		var ae *client.APIError
		if !errors.As(err, &ae) || ae.Code != "os_not_allowed" {
			t.Errorf("%+v: %v", os, err)
		}
	}
	if _, err := client.Enroll(context.Background(), e.enrollParams(tok)); err != nil {
		t.Fatalf("Token nach abgelehntem System verbraucht: %v", err)
	}
}

func TestEnrollRateLimited(t *testing.T) {
	e := newEnv(t)
	limited := false
	for range 8 {
		p := e.enrollParams(protocol.NewToken())
		_, err := client.Enroll(context.Background(), p)
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Code == "rate_limited" {
			limited = true
		}
	}
	if !limited {
		t.Fatal("unbegrenzte Beitrittsversuche möglich")
	}
}

func TestRequestsWithoutCertRejected(t *testing.T) {
	e := newEnv(t)
	pool := x509.NewCertPool()
	pool.AddCert(e.ca.Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	for _, p := range []string{protocol.PathCommands} {
		resp, err := hc.Get(e.url + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s ohne Zertifikat: %d", p, resp.StatusCode)
		}
	}
	for _, p := range []string{protocol.PathHeartbeat, protocol.PathAck, protocol.PathRenew} {
		resp, err := hc.Post(e.url+p, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s ohne Zertifikat: %d", p, resp.StatusCode)
		}
	}
}

func TestCertFromForeignCARejected(t *testing.T) {
	e := newEnv(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Selbst ausgestelltes Zertifikat mit der CN eines echten Agents.
	real := e.enroll()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: real.AgentID},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	pool := x509.NewCertPool()
	pool.AddCert(e.ca.Cert)
	// GetClientCertificate erzwingt das Senden, obwohl die CA nicht passt.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		}}}}
	resp, err := hc.Get(e.url + protocol.PathCommands)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("fremdes Zertifikat angenommen: %d", resp.StatusCode)
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	e := newEnv(t)
	id := e.enroll()
	pool := x509.NewCertPool()
	pool.AddCert(e.ca.Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{id.Cert.Raw}, PrivateKey: id.Key}}}}}
	body := `{"hostname":"PC-01","os":{"family":"windows","version":"10.0.26100","build":26100,"arch":"amd64"},"agent_version":"0.1.0","reboot_pending":false,"busy":false,"exec":"calc"}`
	resp, err := hc.Post(e.url+protocol.PathHeartbeat, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !bytes.Contains(b, []byte("exec")) {
		t.Fatalf("unbekanntes Feld: %d %s", resp.StatusCode, b)
	}
}

// shortLived stellt dem Agent ein Zertifikat aus, das in 25 Tagen abläuft, und
// trägt es wie eine frühere Erneuerung ein.
func (e *env) shortLived(id *client.Identity) *client.Identity {
	e.t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, id.Key)
	if err != nil {
		e.t.Fatal(err)
	}
	back := time.Now().Add(-340 * 24 * time.Hour)
	cert, err := e.ca.SignAgent(csr, id.AgentID, back)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.AddCertificate(context.Background(), id.AgentID, cert, "", time.Now()); err != nil {
		e.t.Fatal(err)
	}
	n := *id
	n.Cert = cert
	return &n
}

func TestRenewal(t *testing.T) {
	e := newEnv(t)
	enrolled := e.enroll()
	id := e.shortLived(enrolled)
	oldSerial := ca.SerialHex(id.Cert)

	var saved atomic.Pointer[client.Identity]
	c, _ := client.New(id)
	defer c.Close()
	l := &client.Loop{Client: c, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		SaveIdentity: func(n *client.Identity) error { saved.Store(n); return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	l.Run(ctx)

	n := saved.Load()
	if n == nil {
		t.Fatal("Zertifikat nicht erneuert")
	}
	if ca.SerialHex(n.Cert) == oldSerial || n.AgentID != id.AgentID {
		t.Fatal("Erneuerung lieferte kein neues Zertifikat für denselben Agent")
	}
	if n.Key.Public().(*ecdsa.PublicKey).Equal(id.Key.Public()) {
		t.Fatal("Erneuerung nutzt den alten Schlüssel")
	}
	if c.Identity() != n {
		t.Fatal("Client nutzt nach der Erneuerung nicht die neue Identität")
	}
	// Nach der ersten Nutzung des neuen Zertifikats sind die alten gesperrt.
	for _, ser := range []string{oldSerial, ca.SerialHex(enrolled.Cert)} {
		if err := e.store.Authenticate(context.Background(), ser, id.AgentID, time.Now()); !errors.Is(err, store.ErrRevoked) {
			t.Fatalf("altes Zertifikat %s nach Erneuerung: %v", ser, err)
		}
	}
	if err := e.store.Authenticate(context.Background(), ca.SerialHex(n.Cert), id.AgentID, time.Now()); err != nil {
		t.Fatalf("neues Zertifikat: %v", err)
	}
	// Zu früh erneuern geht nicht.
	if err := c.Renew(context.Background(), func(*client.Identity) error { return nil }); err == nil {
		t.Fatal("Erneuerung 1 Jahr vor Ablauf angenommen")
	}
}

// M3: Inventar über mTLS, nur neuere Stände ersetzen ältere.
// E34: Stand der Windows-Update-Suche vom Agent bis in die Datenbank.
func TestUpdateStatus(t *testing.T) {
	e := newEnv(t)
	id := e.enroll()
	c, err := client.New(id)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	st := protocol.UpdateStatus{TriedAt: now, CheckedAt: now, Updates: []protocol.PendingUpdate{{ID: "KB5072033", KBs: []string{"KB5072033"}, Title: "Größeres Update"}}}
	if err := c.UpdateStatus(ctx, st); err != nil {
		t.Fatal(err)
	}
	old := st
	old.TriedAt, old.CheckedAt, old.Updates = now.Add(-time.Hour), now.Add(-time.Hour), nil
	if err := c.UpdateStatus(ctx, old); err != nil {
		t.Fatal(err)
	}
	a, err := e.store.GetAgent(ctx, id.AgentID)
	if err != nil || a.Updates == nil || len(a.Updates.Updates) != 1 || a.Updates.Updates[0].Title != "Größeres Update" {
		t.Fatalf("%+v %v", a.Updates, err)
	}
	for name, bad := range map[string]protocol.UpdateStatus{
		"Zukunft": {TriedAt: now.Add(48 * time.Hour)},
		"KB":      {TriedAt: now, Updates: []protocol.PendingUpdate{{ID: "x", KBs: []string{"KB1;calc"}}}},
	} {
		var ae *client.APIError
		if err := c.UpdateStatus(ctx, bad); !errors.As(err, &ae) || ae.Status != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInventory(t *testing.T) {
	e := newEnv(t)
	id := e.enroll()
	c, err := client.New(id)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	inv := protocol.Inventory{CollectedAt: t0, Packages: []protocol.InventoryPackage{
		{ID: "7zip.7zip", Name: "7-Zip 26.05 (x64)", Source: "winget", InstalledVersion: "26.05.00.0", AvailableVersion: "26.06", UpdateAvailable: true, InstallerType: "msi"},
		{ID: `ARP\Machine\X64\Größe`, Name: "Bürosoftware €", InstalledVersion: "Unknown"},
	}}
	if err := c.Inventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Inventory(ctx, id.AgentID)
	if err != nil || !got.CollectedAt.Equal(t0) || len(got.Packages) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Packages[0].Name != "7-Zip 26.05 (x64)" || !got.Packages[0].UpdateAvailable || got.Packages[0].InstallerType != "msi" || got.Packages[1].Name != "Bürosoftware €" {
		t.Errorf("Inventar verfälscht: %+v", got.Packages)
	}

	// Älterer Stand wird angenommen, aber nicht gespeichert.
	old := protocol.Inventory{CollectedAt: t0.Add(-time.Hour), Packages: []protocol.InventoryPackage{{ID: "A.B", InstalledVersion: "1"}}}
	if err := c.Inventory(ctx, old); err != nil {
		t.Fatal(err)
	}
	newer := protocol.Inventory{CollectedAt: t0.Add(time.Minute), Packages: []protocol.InventoryPackage{}}
	if err := c.Inventory(ctx, newer); err != nil {
		t.Fatal(err)
	}
	got, _ = e.store.Inventory(ctx, id.AgentID)
	if !got.CollectedAt.Equal(t0.Add(time.Minute)) || len(got.Packages) != 0 {
		t.Errorf("neuer leerer Stand nicht übernommen: %+v", got)
	}

	var ae *client.APIError
	future := protocol.Inventory{CollectedAt: time.Now().Add(3 * time.Hour), Packages: []protocol.InventoryPackage{}}
	if err := c.Inventory(ctx, future); !errors.As(err, &ae) || ae.Status != 400 {
		t.Errorf("Stand aus der Zukunft: %v", err)
	}
	bad := protocol.Inventory{CollectedAt: t0.Add(2 * time.Minute), Packages: []protocol.InventoryPackage{{ID: "X", Name: "a\x00b"}}}
	if err := c.Inventory(ctx, bad); !errors.As(err, &ae) || ae.Status != 400 {
		t.Errorf("Steuerzeichen angenommen: %v", err)
	}

	if err := e.api.Revoke(ctx, cli, id.AgentID, "Test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Inventory(ctx, protocol.Inventory{CollectedAt: t0.Add(5 * time.Minute)}); !errors.Is(err, client.ErrRevoked) {
		t.Errorf("gesperrter Agent liefert Inventar: %v", err)
	}
}

// Der Beitritt weckt offene Seiten: neuer PC, Token benutzt.
func TestEnrollWakesPages(t *testing.T) {
	e := newEnv(t)
	e.api.Live = live.New()
	wake, cancel := e.api.Live.SubscribeAll()
	defer cancel()
	e.enroll()
	select {
	case <-wake:
	case <-time.After(time.Second):
		t.Error("Beitritt weckt die Seiten nicht")
	}
}

// M4: Fortschritt für die Live-Anzeige, nur für eigene Aufträge.
func TestProgress(t *testing.T) {
	e := newEnv(t)
	e.api.Live = live.New()
	id1, id2 := e.enroll(), e.enroll()
	c1, err := client.New(id1)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	ctx := context.Background()
	jobID, err := e.api.Enqueue(ctx, store.Actor{User: "cli"}, id1.AgentID, protocol.CmdInventoryScan, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := e.api.Enqueue(ctx, store.Actor{User: "cli"}, id2.AgentID, protocol.CmdInventoryScan, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	wake, cancel := e.api.Live.Subscribe(id1.AgentID)
	defer cancel()

	p := protocol.Progress{CommandID: jobID, Seq: 1, At: time.Now(), Kind: protocol.ProgressInventory, Detail: "7 Einträge"}
	if err := c1.Progress(ctx, p); err != nil {
		t.Fatal(err)
	}
	// Mit Nummern (ab Agent 0.9.2).
	if err := c1.Progress(ctx, protocol.Progress{CommandID: jobID, Seq: 2, At: time.Now(), Kind: protocol.ProgressPkgStart,
		Package: "7zip.7zip", Index: 1, Total: 7}); err != nil {
		t.Fatal(err)
	}
	if got := e.api.Live.Progress(jobID); len(got) != 2 || got[0].Detail != "7 Einträge" || got[1].Total != 7 {
		t.Errorf("gespeichert: %+v", got)
	}
	select {
	case <-wake:
	case <-time.After(time.Second):
		t.Error("Live-Ansicht nicht geweckt")
	}
	var ae *client.APIError
	p.CommandID = foreign
	if err := c1.Progress(ctx, p); !errors.As(err, &ae) || ae.Status != 404 {
		t.Errorf("fremder Auftrag: %v", err)
	}
	p.CommandID, p.Kind = jobID, "unbekannt"
	if err := c1.Progress(ctx, p); !errors.As(err, &ae) || ae.Status != 400 {
		t.Errorf("unbekannte Art: %v", err)
	}
	if got := e.api.Live.Progress(foreign); got != nil {
		t.Errorf("fremder Fortschritt gespeichert: %+v", got)
	}
}

// M5: Policy über Heartbeat und Long-Poll, Abruf, geplante Ergebnisse.
func TestPolicyAndScheduledResult(t *testing.T) {
	e := newEnv(t)
	id1, id2 := e.enroll(), e.enroll()
	c1, err := client.New(id1)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	ctx := context.Background()
	hb := protocol.Heartbeat{Hostname: "PC-01", OS: win11(), Version: "0.6.0"}
	r, err := c1.Heartbeat(ctx, hb)
	if err != nil || r.PolicyVersion != protocol.DefaultPolicy().Version {
		t.Fatalf("Standard-Version: %+v %v", r, err)
	}
	if _, err := e.store.SetSettings(ctx, store.Actor{User: "cli"}, store.ScopeGlobal, "", map[string]json.RawMessage{"reboot": json.RawMessage(`"never"`)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	r, _ = c1.Heartbeat(ctx, hb)
	p, err := c1.Policy(ctx)
	if err != nil || p.Validate() != nil || p.Reboot != "never" || p.Version != r.PolicyVersion {
		t.Fatalf("Policy: %+v %v", p, err)
	}

	// Eine Änderung weckt das Long-Polling sofort.
	got := make(chan string, 1)
	go func() {
		r, _ := c1.Poll(ctx)
		v := r.PolicyVersion
		got <- v
	}()
	time.Sleep(300 * time.Millisecond)
	e.store.SetSettings(ctx, store.Actor{User: "cli"}, store.ScopeGlobal, "", map[string]json.RawMessage{"max_deferrals": json.RawMessage(`1`)}, time.Now())
	e.api.PolicyChanged()
	select {
	case v := <-got:
		if v == p.Version || v == "" {
			t.Errorf("Poll mit alter Version %q", v)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Error("Poll nicht geweckt")
	}

	// Ergebnis eines geplanten Laufs ohne Auftrag beim Server.
	runID := protocol.NewID()
	data, _ := json.Marshal(protocol.RunData{Winget: &protocol.PartResult{Status: "done", Detail: "keine Updates verfügbar"},
		Schedule: &protocol.ScheduleInfo{Kind: protocol.RunKindCatchUp, InWindow: false}})
	res := protocol.Result{CommandID: runID, Status: protocol.AckDone, StartedAt: time.Now().Add(-time.Minute), FinishedAt: time.Now(), Data: data, Trigger: protocol.TriggerSchedule}
	if err := c1.Result(ctx, res); err != nil {
		t.Fatal(err)
	}
	if err := c1.Result(ctx, res); err != nil {
		t.Errorf("doppelt: %v", err)
	}
	run, _, err := e.store.GetRun(ctx, runID)
	if err != nil || run.Trigger != store.TriggerSchedule || run.CreatedBy != store.ScheduleActor || run.AgentID != id1.AgentID {
		t.Fatalf("Lauf: %+v %v", run, err)
	}
	// Ohne Kennzeichnung bleibt eine unbekannte ID unbekannt.
	res.CommandID, res.Trigger = protocol.NewID(), ""
	var ae *client.APIError
	if err := c1.Result(ctx, res); !errors.As(err, &ae) || ae.Status != 404 {
		t.Errorf("unbekannter Auftrag: %v", err)
	}
	// Ein anderer Agent kann die ID nicht übernehmen.
	c2, _ := client.New(id2)
	defer c2.Close()
	res.CommandID, res.Trigger = runID, protocol.TriggerSchedule
	if err := c2.Result(ctx, res); !errors.As(err, &ae) || ae.Status != 404 {
		t.Errorf("fremde ID: %v", err)
	}
}
