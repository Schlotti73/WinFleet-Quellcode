package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// putSetup legt ein signiertes Setup direkt in die Ablage, wie es
// releases.Import nach allen Prüfungen täte.
func putSetup(t *testing.T, repo *releases.Repo, priv ed25519.PrivateKey, a release.Agent, msi []byte) release.Setup {
	t.Helper()
	sum := sha256.Sum256(msi)
	s := release.Setup{Kind: release.KindSetup, Version: a.Version, File: release.SetupFile(a.Version), Size: int64(len(msi)),
		SHA256: hex.EncodeToString(sum[:]), AgentSHA256: a.SHA256, RuntimeVersion: a.Runtime.Version, RuntimeSHA256: a.Runtime.ZipSHA256,
		Created: time.Now().UTC()}
	b, err := release.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(repo.Dir, release.KindSetup, a.Version)
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "manifest.json"), b, 0o600)
	os.WriteFile(filepath.Join(d, "manifest.json.sig"), release.EncodeSignature(release.Sign(priv, b)), 0o600)
	os.WriteFile(filepath.Join(d, s.File), msi, 0o600)
	return s
}

func countAudit(t *testing.T, st *store.Store, action string) int {
	t.Helper()
	log, err := st.Audit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range log {
		if e.Action == action {
			n++
		}
	}
	return n
}

func TestSetupDownload(t *testing.T) {
	e := newEnv(t)
	e.srv.CAFingerprint, e.srv.AgentURL = "ab12cd", "https://srv:8443"
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &releases.Repo{Dir: t.TempDir(), Key: pub}
	e.srv.Releases = repo
	ctx := context.Background()
	a := agentRelease("0.8.1", "0.7.0")
	msi := []byte("MSI 0.8.1 " + strings.Repeat("x", 5000))
	s := putSetup(t, repo, priv, a, msi)
	if _, err := e.st.AddAgentRelease(ctx, store.Actor{User: "cli"}, a, true, e.now); err != nil {
		t.Fatal(err)
	}

	// Ohne Sitzung: zur Anmeldung, nichts ausgeliefert.
	if w := e.do("GET", "/tokens/setup/0.8.1", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("ohne Anmeldung: %d %s", w.Code, w.Header().Get("Location"))
	}
	csrf := e.loggedIn()

	// Nicht freigegeben: kein Download, Hinweis auf der Seite.
	if body := e.do("GET", "/tokens", nil).Body.String(); !strings.Contains(body, "nicht freigegeben") || strings.Contains(body, "/tokens/setup/0.8.1") {
		t.Errorf("Seite vor der Freigabe:\n%s", body)
	}
	if w := e.do("GET", "/tokens/setup/0.8.1", nil); w.Code != http.StatusNotFound {
		t.Errorf("Download vor der Freigabe: %d", w.Code)
	}
	if err := e.st.SetReleaseApproval(ctx, store.Actor{User: "cli"}, "0.8.1", true, e.now); err != nil {
		t.Fatal(err)
	}

	body := e.do("GET", "/tokens", nil).Body.String()
	for _, want := range []string{`href="/tokens/setup/0.8.1"`, s.SHA256, "winfleet-agent-0.8.1.msi"} {
		if !strings.Contains(body, want) {
			t.Errorf("Token-Seite ohne %q", want)
		}
	}
	// Die Vorlage steht dauerhaft da, mit Platzhalter statt Token.
	for _, want := range []string{"Befehl für den PC (Vorlage)", "'TOKEN=&lt;TOKEN&gt;'", "$env:WINFLEET_TOKEN = '&lt;TOKEN&gt;'", "-Filter 'winfleet-agent-0.8.1.msi'"} {
		if !strings.Contains(body, want) {
			t.Errorf("Vorlage ohne %q", want)
		}
	}
	// Der Aufruf mit neuem Token nennt den echten Dateinamen; die Vorlage
	// ist dann ausgeblendet, damit niemand den Platzhalter kopiert.
	body = e.do("POST", "/tokens", url.Values{"csrf": {csrf}, "notiz": {"PC"}, "laufzeit": {"1h"}}).Body.String()
	if !strings.Contains(body, "-Filter 'winfleet-agent-0.8.1.msi'") || !strings.Contains(body, "$p.ExitCode") {
		t.Errorf("Aufruf ohne Dateinamen:\n%s", body)
	}
	// Das MSI sucht der Befehl selbst (kein cd vorher, H4); Pfade stehen in
	// Anführungszeichen, sonst trennt Start-Process sie an Leerzeichen.
	for _, want := range []string{`"$env:USERPROFILE\Downloads"`, "'/i', \"`\"$($msi.FullName)`\"\"", "'/l*v', \"`\"$env:TEMP\\winfleet-msi.log`\"\")"} {
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Errorf("Aufruf ohne %s", want)
		}
	}
	if strings.Contains(body, "&lt;TOKEN&gt;") || !regexp.MustCompile(`'TOKEN=[A-Z2-7]{40,}'`).MatchString(body) {
		t.Errorf("frisches Token statt Platzhalter erwartet:\n%s", body)
	}

	w := e.do("GET", "/tokens/setup/0.8.1", nil)
	if w.Code != http.StatusOK || w.Body.String() != string(msi) {
		t.Fatalf("Download: %d %d Byte", w.Code, w.Body.Len())
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="winfleet-agent-0.8.1.msi"` {
		t.Errorf("Content-Disposition %q", cd)
	}
	if w.Header().Get("Content-Length") != "5010" || w.Header().Get("Content-Type") != "application/x-msi" {
		t.Errorf("Kopf: %v", w.Header())
	}
	if n := countAudit(t, e.st, "setup.download"); n != 1 {
		t.Errorf("Audit setup.download: %d", n)
	}

	// Verändertes MSI in der Ablage: nicht ausgeliefert, nicht als Download
	// protokolliert.
	stored := filepath.Join(repo.Dir, release.KindSetup, "0.8.1", s.File)
	os.WriteFile(stored, append([]byte("XSI"), msi[3:]...), 0o600)
	if w := e.do("GET", "/tokens/setup/0.8.1", nil); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "XSI") {
		t.Errorf("verändertes MSI: %d", w.Code)
	}
	if n := countAudit(t, e.st, "setup.download"); n != 1 {
		t.Errorf("Audit nach abgelehntem Download: %d", n)
	}
	// Fremd signiertes Manifest: wird weder angeboten noch ausgeliefert.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os.RemoveAll(filepath.Join(repo.Dir, release.KindSetup, "0.8.1"))
	putSetup(t, repo, other, a, msi)
	if body := e.do("GET", "/tokens", nil).Body.String(); strings.Contains(body, "/tokens/setup/0.8.1") {
		t.Error("fremd signiertes Setup angeboten")
	}
	if w := e.do("GET", "/tokens/setup/0.8.1", nil); w.Code == http.StatusOK {
		t.Error("fremd signiertes Setup ausgeliefert")
	}
	for _, v := range []string{"0.9.9", "..%2F0.8.1", "0.8.1.msi"} {
		if w := e.do("GET", "/tokens/setup/"+v, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", v, w.Code)
		}
	}
}

// Ein MSI in Originalgröße geht über eine echte Verbindung, gestreamt und
// mit verlängerter Schreibfrist.
func TestSetupDownloadLarge(t *testing.T) {
	if testing.Short() {
		t.Skip("großer Download")
	}
	e := newEnv(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &releases.Repo{Dir: t.TempDir(), Key: pub}
	e.srv.Releases = repo
	ctx := context.Background()
	a := agentRelease("0.8.1", "0.7.0")
	msi := make([]byte, 120<<20)
	rand.Read(msi)
	putSetup(t, repo, priv, a, msi)
	e.st.AddAgentRelease(ctx, store.Actor{User: "cli"}, a, true, e.now)
	e.st.SetReleaseApproval(ctx, store.Actor{User: "cli"}, "0.8.1", true, e.now)
	e.loggedIn()

	ts := httptestTLS(t, e)
	req, _ := http.NewRequest("GET", ts.URL+"/tokens/setup/0.8.1", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: e.jar})
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	want := sha256.Sum256(msi)
	if err != nil || resp.StatusCode != http.StatusOK || n != int64(len(msi)) || hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(want[:]) {
		t.Fatalf("Download: %d, %d Byte, %v", resp.StatusCode, n, err)
	}
}

// httptestTLS startet den Handler hinter einer echten TLS-Verbindung. Die
// Schreibfrist ist absichtlich viel kürzer als der Download: Er gelingt nur,
// wenn der Handler sie verlängert.
func httptestTLS(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(e.h)
	ts.Config.WriteTimeout = 50 * time.Millisecond
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}
