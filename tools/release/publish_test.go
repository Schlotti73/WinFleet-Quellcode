package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// serverRelease legt einen Release-Ordner nur mit Server an, wie ihn
// tools/release build schreibt (ohne Signatur).
func serverRelease(t *testing.T, root, version string) string {
	t.Helper()
	dir := filepath.Join(root, version)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, release.ServerFileWindows), []byte("server "+version), 0o644)
	os.WriteFile(filepath.Join(dir, release.ServerFileLinux), []byte("linux "+version), 0o644)
	os.WriteFile(filepath.Join(dir, release.NoticesFile), []byte("Lizenzen"), 0o644)
	os.WriteFile(filepath.Join(dir, release.LicenseFile), []byte("Lizenz"), 0o644)
	sv, err := serverManifest(dir, version, "Testversion")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeManifest(dir, release.KindServer, version, sv); err != nil {
		t.Fatal(err)
	}
	if err := writeSums(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPublish(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	root := t.TempDir()
	pass := "ein gutes langes Passwort"
	keyPath := filepath.Join(t.TempDir(), "k.wfkey")
	b, _ := release.EncryptKey(sk, []byte(pass))
	os.WriteFile(keyPath, b, 0o600)
	hist := filepath.Join(t.TempDir(), "veroeffentlicht.json")
	yes := func(string) bool { return true }
	base := publishOpts{keyPath: keyPath, pubHex: hex.EncodeToString(pub), outRoot: root, history: hist, ask: yes,
		baseURL: "https://example.invalid/v%s/"}

	calls := stubPass(t, pass)
	o := base
	o.dir, o.channel = serverRelease(t, root, "0.9.16"), release.ChannelPreview
	os.WriteFile(filepath.Join(o.dir, release.RestoreFile), []byte("restore"), 0o644)
	if err := writeSums(o.dir); err != nil {
		t.Fatal(err)
	}
	if err := publish(o); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Errorf("%d Passworteingaben statt einer", *calls)
	}
	ch, err := loadChannel(filepath.Join(root, "vorschau.json"), pub, release.ChannelPreview)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Version != "0.9.16" || ch.URL != "https://example.invalid/v0.9.16/winfleet-0.9.16.zip" {
		t.Errorf("Kanaldatei: %+v", ch)
	}
	if err := checkPackage(filepath.Join(root, ch.File), pub, ch); err != nil {
		t.Fatalf("Paket: %v", err)
	}
	if p, _ := os.ReadFile(filepath.Join(root, "Signiert-0.9.16.txt")); !strings.Contains(string(p), ch.SHA256) {
		t.Error("Protokoll ohne SHA-256 des Pakets")
	}
	// winfleet-restore.exe liegt neben dem Paket, nie darin: Server bis
	// 0.9.18 lehnten es sonst ab.
	asset := filepath.Join(root, "winfleet-restore-0.9.16.exe")
	sum, _, err := fileSum(asset)
	if p, _ := os.ReadFile(filepath.Join(root, "Signiert-0.9.16.txt")); err != nil || !strings.Contains(string(p), sum) {
		t.Errorf("winfleet-restore neben dem Paket: %v", err)
	}
	if names, err := release.PackageNames(o.dir); err != nil || slices.Contains(names, release.RestoreFile) {
		t.Errorf("Paketinhalt: %v %v", names, err)
	}

	// Rückwärts: abgelehnt, bevor nach dem Passwort gefragt wird
	calls = stubPass(t, pass)
	o.dir = serverRelease(t, root, "0.9.15")
	if err := publish(o); err == nil || *calls != 0 {
		t.Fatalf("rückwärts: %v, %d Passworteingaben", err, *calls)
	}

	// Vorschau als stabil übernehmen: gleiches Paket, neue Kanaldatei
	stubPass(t, pass)
	p := base
	p.promoted = &ch
	if err := publish(p); err != nil {
		t.Fatal(err)
	}
	st, err := loadChannel(filepath.Join(root, "aktuell.json"), pub, release.ChannelStable)
	if err != nil || st.SHA256 != ch.SHA256 || st.Version != ch.Version {
		t.Fatalf("aktuell.json: %+v %v", st, err)
	}
	// Eine Vorschau gilt nie als stabil
	if _, err := loadChannel(filepath.Join(root, "vorschau.json"), pub, release.ChannelStable); err == nil {
		t.Error("Vorschau als stabil angenommen")
	}
}
