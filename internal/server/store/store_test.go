package store

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"sync"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	cli = Actor{User: "cli"}
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var serial int64 = 1000

func fakeSigner(now time.Time) SignFunc {
	return func(string) (*x509.Certificate, error) {
		serial++
		return &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}, nil
	}
}

func req() protocol.EnrollRequest {
	return protocol.EnrollRequest{Hostname: "PC-01", Version: "0.1.0",
		OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}
}

func enroll(t *testing.T, s *Store) (string, *x509.Certificate) {
	t.Helper()
	tok, _, err := s.CreateEnrollmentToken(ctx, cli, "", DefaultTokenTTL, t0)
	if err != nil {
		t.Fatal(err)
	}
	id, cert, err := s.Enroll(ctx, tok, req(), "10.0.0.5", fakeSigner(t0), t0)
	if err != nil {
		t.Fatal(err)
	}
	return id, cert
}

func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "winfleet.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateEnrollmentToken(ctx, cli, "x", time.Hour, t0); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if a, _ := s.Audit(ctx, 10); len(a) != 1 {
		t.Fatalf("Audit nach Neustart: %d Einträge", len(a))
	}
}

func TestTokenSingleUse(t *testing.T) {
	s := open(t)
	tok, _, _ := s.CreateEnrollmentToken(ctx, cli, "", DefaultTokenTTL, t0)
	if _, _, err := s.Enroll(ctx, tok, req(), "", fakeSigner(t0), t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Enroll(ctx, tok, req(), "", fakeSigner(t0), t0); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("zweiter Beitritt mit demselben Token: %v", err)
	}
}

func TestTokenConcurrentUse(t *testing.T) {
	s := open(t)
	tok, _, _ := s.CreateEnrollmentToken(ctx, cli, "", DefaultTokenTTL, t0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.Enroll(ctx, tok, req(), "", fakeSignerLocked(&mu, t0), t0); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d gleichzeitige Beitritte mit einem Token erfolgreich", ok)
	}
}

func fakeSignerLocked(mu *sync.Mutex, now time.Time) SignFunc {
	return func(id string) (*x509.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		return fakeSigner(now)(id)
	}
}

func TestTokenExpiredAndFailedSign(t *testing.T) {
	s := open(t)
	tok, _, _ := s.CreateEnrollmentToken(ctx, cli, "", time.Hour, t0)
	if _, _, err := s.Enroll(ctx, tok, req(), "", fakeSigner(t0), t0.Add(time.Hour)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("abgelaufenes Token: %v", err)
	}
	tok, _, _ = s.CreateEnrollmentToken(ctx, cli, "", time.Hour, t0)
	fail := func(string) (*x509.Certificate, error) { return nil, errors.New("kaputt") }
	if _, _, err := s.Enroll(ctx, tok, req(), "", fail, t0); err == nil {
		t.Fatal("Fehler beim Signieren nicht weitergegeben")
	}
	if _, _, err := s.Enroll(ctx, tok, req(), "", fakeSigner(t0), t0); err != nil {
		t.Fatalf("Token nach gescheitertem Beitritt verbraucht: %v", err)
	}
	if _, _, err := s.Enroll(ctx, "UNBEKANNT", req(), "", fakeSigner(t0), t0); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unbekanntes Token: %v", err)
	}
}

func TestAuthenticateAndRevoke(t *testing.T) {
	s := open(t)
	id, cert := enroll(t, s)
	ser := cert.SerialNumber.Text(16)
	if err := s.Authenticate(ctx, ser, id, t0); err != nil {
		t.Fatal(err)
	}
	other, _ := enroll(t, s)
	if err := s.Authenticate(ctx, ser, other, t0); !errors.Is(err, ErrUnknownCert) {
		t.Fatalf("Zertifikat eines anderen Agents angenommen: %v", err)
	}
	if err := s.Authenticate(ctx, "ffff", id, t0); !errors.Is(err, ErrUnknownCert) {
		t.Fatalf("unbekannte Seriennummer: %v", err)
	}
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, t0, time.Hour)
	if err := s.EnqueueJob(ctx, cli, id, c, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAgent(ctx, cli, id, "Test", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(ctx, ser, id, t0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("gesperrter Agent angenommen: %v", err)
	}
	if j, _ := s.GetJob(ctx, c.ID); j.Status != "cancelled" {
		t.Fatalf("offener Auftrag nach Sperre: %s", j.Status)
	}
	c2, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, t0, time.Hour)
	if err := s.EnqueueJob(ctx, cli, id, c2, t0); !errors.Is(err, ErrAgentInactive) {
		t.Fatalf("Auftrag an gesperrten Agent: %v", err)
	}
	if err := s.RevokeAgent(ctx, cli, "0000", "", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Sperre unbekannter Agent: %v", err)
	}
}

func TestRenewSupersedesOldCert(t *testing.T) {
	s := open(t)
	id, old := enroll(t, s)
	s.Authenticate(ctx, old.SerialNumber.Text(16), id, t0)
	later := t0.Add(340 * 24 * time.Hour)
	nc, _ := fakeSigner(later)(id)
	if err := s.AddCertificate(ctx, id, nc, "", later); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(ctx, old.SerialNumber.Text(16), id, later); err != nil {
		t.Fatalf("altes Zertifikat vor erster Nutzung des neuen gesperrt: %v", err)
	}
	if err := s.Authenticate(ctx, nc.SerialNumber.Text(16), id, later); err != nil {
		t.Fatal(err)
	}
	if err := s.Authenticate(ctx, old.SerialNumber.Text(16), id, later); !errors.Is(err, ErrRevoked) {
		t.Fatalf("altes Zertifikat nach Nutzung des neuen noch gültig: %v", err)
	}
	if err := s.Authenticate(ctx, nc.SerialNumber.Text(16), id, later.Add(366*24*time.Hour)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("abgelaufenes Zertifikat angenommen: %v", err)
	}
}

func TestJobDelivery(t *testing.T) {
	s := open(t)
	id, _ := enroll(t, s)
	other, _ := enroll(t, s)
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdWingetUpgrade, protocol.PackageParams{ID: "Mozilla.Firefox"}, t0, time.Hour)
	if err := s.EnqueueJob(ctx, cli, id, c, t0); err != nil {
		t.Fatal(err)
	}
	bad := protocol.Command{ID: protocol.NewID(), Name: "shell.exec", IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.EnqueueJob(ctx, cli, id, bad, t0); !errors.Is(err, protocol.ErrUnknownCommand) {
		t.Fatalf("ungültiger Befehl in der Datenbank: %v", err)
	}
	if got, _ := s.NextCommands(ctx, other, 10, t0); len(got) != 0 {
		t.Fatal("Befehl an falschen Agent zugestellt")
	}
	got, err := s.NextCommands(ctx, id, 10, t0)
	if err != nil || len(got) != 1 || got[0].ID != c.ID {
		t.Fatalf("Zustellung: %v %+v", err, got)
	}
	if _, err := got[0].Validate(t0); err != nil {
		t.Fatalf("zugestellter Befehl nicht gültig: %v", err)
	}
	if got, _ := s.NextCommands(ctx, id, 10, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatal("vor Ablauf der Wartezeit erneut zugestellt")
	}
	if got, _ := s.NextCommands(ctx, id, 10, t0.Add(RedeliverAfter)); len(got) != 1 {
		t.Fatal("unbestätigter Befehl nicht erneut zugestellt")
	}
	if err := s.Ack(ctx, other, protocol.Ack{CommandID: c.ID, Status: protocol.AckDone}, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fremder Agent bestätigt Auftrag: %v", err)
	}
	if err := s.Ack(ctx, id, protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}, t0); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NextCommands(ctx, id, 10, t0.Add(time.Hour/2)); len(got) != 0 {
		t.Fatal("angenommener Befehl erneut zugestellt")
	}
	s.Ack(ctx, id, protocol.Ack{CommandID: c.ID, Status: protocol.AckDone}, t0)
	s.Ack(ctx, id, protocol.Ack{CommandID: c.ID, Status: protocol.AckAccepted}, t0)
	if j, _ := s.GetJob(ctx, c.ID); j.Status != "done" {
		t.Fatalf("abgeschlossener Auftrag geändert: %s", j.Status)
	}
}

func TestJobExpires(t *testing.T) {
	s := open(t)
	id, _ := enroll(t, s)
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdWUScan, nil, t0, time.Minute)
	if err := s.EnqueueJob(ctx, cli, id, c, t0); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NextCommands(ctx, id, 10, t0.Add(time.Minute)); len(got) != 0 {
		t.Fatal("abgelaufener Befehl zugestellt")
	}
	if j, _ := s.GetJob(ctx, c.ID); j.Status != "expired" {
		t.Fatalf("Status %s, erwartet expired", j.Status)
	}
}

func TestAuditImmutable(t *testing.T) {
	s := open(t)
	s.CreateEnrollmentToken(ctx, cli, "", time.Hour, t0)
	if _, err := s.w.ExecContext(ctx, `UPDATE audit_log SET actor = 'x'`); err == nil {
		t.Error("Audit-Log ließ sich ändern")
	}
	if _, err := s.w.ExecContext(ctx, `DELETE FROM audit_log`); err == nil {
		t.Error("Audit-Log ließ sich löschen")
	}
}

func TestBackupBeforeMigration(t *testing.T) {
	s := open(t)
	dst := filepath.Join(t.TempDir(), "kopie.db")
	if err := s.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
	b, err := Open(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
}

func TestResultStoredOnce(t *testing.T) {
	s := open(t)
	id, _ := enroll(t, s)
	other, _ := enroll(t, s)
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, t0, time.Hour)
	s.EnqueueJob(ctx, cli, id, c, t0)
	r := protocol.Result{CommandID: c.ID, Status: protocol.AckDone, StartedAt: t0, FinishedAt: t0.Add(time.Second), Data: []byte(`{"n":1}`)}
	if err := s.SaveResult(ctx, other, r); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fremder Agent liefert Ergebnis: %v", err)
	}
	if err := s.SaveResult(ctx, id, r); err != nil {
		t.Fatal(err)
	}
	r2 := r
	r2.Status, r2.Data = protocol.AckFailed, []byte(`{"n":2}`)
	if err := s.SaveResult(ctx, id, r2); err != nil {
		t.Fatalf("doppeltes Nachliefern muss klappen: %v", err)
	}
	j, _ := s.GetJob(ctx, c.ID)
	if j.Status != "done" || j.Result != `{"n":1}` || j.FinishedAt.IsZero() {
		t.Fatalf("Ergebnis überschrieben oder fehlt: %+v", j)
	}
}

func TestDeleteAgentOnlyAfterRevoke(t *testing.T) {
	s := open(t)
	id, cert := enroll(t, s)
	other, _ := enroll(t, s)
	ser := cert.SerialNumber.Text(16)
	c, _ := protocol.NewCommand(protocol.NewID(), protocol.CmdInventoryScan, nil, t0, time.Hour)
	if err := s.EnqueueJob(ctx, cli, id, c, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSettings(ctx, cli, ScopePC, id, map[string]json.RawMessage{"windows": json.RawMessage(`[]`)}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddExclusion(ctx, cli, ExclusionRule{Scope: ScopePC, ScopeID: id, Kind: "package", Target: "Foo.Bar", Action: "exclude"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteAgent(ctx, cli, id, t0); !errors.Is(err, ErrNotRevoked) {
		t.Fatalf("aktiver PC gelöscht: %v", err)
	}
	mark := []protocol.BackupMarker{{Volume: "11111111-2222-3333-4444-555555555555", Path: `\Spiele`, SHA256: strings.Repeat("a", 64), State: protocol.MarkerPending}}
	if err := s.NoteBackupMarkers(ctx, id, mark, true, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAgent(ctx, cli, id, "ausgemustert", t0); err != nil {
		t.Fatal(err)
	}
	d, err := s.DeleteAgent(ctx, cli, id, t0)
	if err != nil || d.Hostname != "PC-01" || d.Jobs != 1 {
		t.Fatalf("Löschen: %+v %v", d, err)
	}
	if _, err := s.GetAgent(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PC nach dem Löschen: %v", err)
	}
	if err := s.Authenticate(ctx, ser, id, t0); !errors.Is(err, ErrUnknownCert) {
		t.Fatalf("Zertifikat des gelöschten PCs: %v", err)
	}
	set, _ := s.Settings(ctx)
	for _, x := range set {
		if x.ScopeID == id {
			t.Errorf("Einstellung des gelöschten PCs: %+v", x)
		}
	}
	ex, _ := s.ExclusionRules(ctx)
	for _, x := range ex {
		if x.ScopeID == id {
			t.Errorf("Ausnahme des gelöschten PCs: %+v", x)
		}
	}
	if m, _ := s.BackupMarkers(ctx, "*"); len(m) != 0 {
		t.Errorf("Markierung des gelöschten PCs: %+v", m)
	}
	if _, err := s.GetAgent(ctx, other); err != nil {
		t.Fatalf("anderer PC betroffen: %v", err)
	}
	list, _ := s.Audit(ctx, 50)
	found := false
	for _, e := range list {
		found = found || (e.Action == "agent.delete" && e.Target == id)
	}
	if !found {
		t.Error("agent.delete fehlt im Audit-Log")
	}
	if _, err := s.DeleteAgent(ctx, cli, id, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zweites Löschen: %v", err)
	}
}
