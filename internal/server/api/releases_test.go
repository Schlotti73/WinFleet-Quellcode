package api_test

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
)

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Der Agent holt Manifest und Datei über mTLS; die Signatur prüft er selbst.
func TestReleaseDownload(t *testing.T) {
	e := newEnv(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	src := t.TempDir()
	manifest := []byte(`{"version":"1.0.1","files":{}}`)
	zp := filepath.Join(src, release.RuntimeFile("1.0.1"))
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("manifest.json")
	w.Write(manifest)
	zw.Close()
	f.Close()
	zb, _ := os.ReadFile(zp)
	rm := release.Runtime{Kind: release.KindRuntime, Version: "1.0.1", File: release.RuntimeFile("1.0.1"), Size: int64(len(zb)),
		SHA256: hexSum(zb), ManifestSHA256: hexSum(manifest), Created: time.Now()}
	exe := []byte(strings.Repeat("A", 70000))
	os.WriteFile(filepath.Join(src, release.AgentFile), exe, 0o600)
	am := release.Agent{Kind: release.KindAgent, Version: "0.8.1", MinVersion: "0.7.0", File: release.AgentFile, Size: int64(len(exe)),
		SHA256: hexSum(exe), ScriptsSHA256: strings.Repeat("1", 64), Runtime: rm.Ref(), Created: time.Now()}
	for name, v := range map[string]any{release.ManifestFile("runtime", "1.0.1"): rm, release.ManifestFile("agent", "0.8.1"): am} {
		b, _ := release.Marshal(v)
		os.WriteFile(filepath.Join(src, name), b, 0o600)
		os.WriteFile(filepath.Join(src, name+".sig"), release.EncodeSignature(release.Sign(priv, b)), 0o600)
	}
	repo := &releases.Repo{Dir: t.TempDir(), Key: pub}
	if _, err := repo.Import(src, false); err != nil {
		t.Fatal(err)
	}
	e.api.Releases = repo

	c, err := client.New(e.enroll())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	env, err := c.ReleaseManifest(ctx, release.KindAgent, "0.8.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := release.OpenAgent(pub, env, "0.8.1"); err != nil || got.SHA256 != am.SHA256 {
		t.Fatalf("Manifest: %+v %v", got, err)
	}
	dst := filepath.Join(t.TempDir(), "a.exe")
	if err := c.DownloadRelease(ctx, release.KindAgent, "0.8.1", dst, am.Size); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); hexSum(b) != am.SHA256 {
		t.Error("Datei weicht ab")
	}
	// Mehr als erwartet wird nicht angenommen.
	dst2 := filepath.Join(t.TempDir(), "b.exe")
	if err := c.DownloadRelease(ctx, release.KindAgent, "0.8.1", dst2, am.Size-1); err == nil {
		t.Error("zu große Datei angenommen")
	}
	if _, err := os.Stat(dst2); err == nil {
		t.Error("abgebrochene Datei liegt noch da")
	}
	var ae *client.APIError
	if _, err := c.ReleaseManifest(ctx, release.KindAgent, "0.9.0"); !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
		t.Errorf("unbekannte Version: %v", err)
	}
	if _, err := c.ReleaseManifest(ctx, "evil", "0.8.1"); err == nil {
		t.Error("unbekannte Art angefragt")
	}
	// Ohne Client-Zertifikat gibt es nichts.
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Get(e.url + "/v1/release/agent/0.8.1/file")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("ohne Zertifikat: %d", resp.StatusCode)
	}
}
