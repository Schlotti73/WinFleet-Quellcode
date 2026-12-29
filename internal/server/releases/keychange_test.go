package releases

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// Ein Ordner mit Schlüsselwechsel und einem schon mit dem neuen Schlüssel
// signierten Release lässt sich in einem Schritt importieren (E27).
func TestImportKeyChange(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	resPub, resPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: oldPub, Reserve: resPub}

	src := makeDir(t, newPriv, "0.9.16", "1.1.0")
	if _, err := repo.Import(src, false); err == nil {
		t.Fatal("Release mit neuem Schlüssel ohne Wechsel angenommen")
	}
	k := release.KeyChange{Kind: release.KindKeyChange, Seq: 1, OldKey: hex.EncodeToString(oldPub), NewKey: hex.EncodeToString(newPub),
		Created: time.Now().UTC()}
	b, _ := release.Marshal(k)
	name := filepath.Join(src, release.KeyChangeFile(1))
	// Mit dem alten Hauptschlüssel signiert: abgelehnt
	os.WriteFile(name, b, 0o600)
	os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(oldPriv, b)), 0o600)
	if _, err := repo.Import(src, false); err == nil {
		t.Fatal("Wechsel mit Hauptschlüssel angenommen")
	}
	os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(resPriv, b)), 0o600)
	imp, err := repo.Import(src, false)
	if err != nil || imp.KeyChanges != 1 || len(imp.Agents) != 1 {
		t.Fatalf("Import mit Wechsel: %+v %v", imp, err)
	}
	if !repo.CurrentKey().Equal(newPub) {
		t.Fatal("geltender Schlüssel nicht gewechselt")
	}
	envs, err := repo.KeyChanges()
	if err != nil || len(envs) != 1 {
		t.Fatalf("ausgelieferte Wechsel: %d %v", len(envs), err)
	}
	// Jetzt gilt der alte Schlüssel nicht mehr
	if _, err := repo.Import(makeDir(t, oldPriv, "0.9.17", "1.1.1"), false); err == nil {
		t.Fatal("Release mit altem Schlüssel nach dem Wechsel angenommen")
	}
	// Erneuter Import desselben Wechsels ändert nichts
	if imp, err := repo.Import(src, false); err != nil || imp.KeyChanges != 0 {
		t.Fatalf("erneuter Import: %+v %v", imp, err)
	}
}

func addKeyChange(t *testing.T, dir string, oldPub, newPub ed25519.PublicKey, resPriv ed25519.PrivateKey) {
	t.Helper()
	k := release.KeyChange{Kind: release.KindKeyChange, Seq: 1, OldKey: hex.EncodeToString(oldPub), NewKey: hex.EncodeToString(newPub),
		Created: time.Now().UTC()}
	b, _ := release.Marshal(k)
	name := filepath.Join(dir, release.KeyChangeFile(1))
	os.WriteFile(name, b, 0o600)
	os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(resPriv, b)), 0o600)
}

// Nach einem Schlüsselwechsel ist das Manifest eines schon abgelegten
// Laufzeitpakets mit dem alten Schlüssel signiert. Ein neues Agent-Release
// bringt es mit dem neuen Schlüssel mit; es ersetzt das alte, wenn das Paket
// genau gleich ist (Probe H1 auf der VM, 2026-12-21).
func TestRuntimeResignAfterKeyChange(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	resPub, resPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: oldPub, Reserve: resPub}
	if _, err := repo.Import(makeDir(t, oldPriv, "0.9.15", "1.1.0"), false); err != nil {
		t.Fatal(err)
	}

	src := makeDir(t, newPriv, "0.9.16", "1.1.0")
	addKeyChange(t, src, oldPub, newPub, resPriv)
	// Ohne Laufzeit-Manifest im Ordner: Das abgelegte gilt nicht mehr.
	rt := filepath.Join(src, release.ManifestFile(release.KindRuntime, "1.1.0"))
	rtb, _ := os.ReadFile(rt)
	rts, _ := os.ReadFile(rt + ".sig")
	os.Remove(rt)
	os.Remove(rt + ".sig")
	if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "früheren Schlüssel") {
		t.Fatalf("Agent mit Laufzeitpaket unter altem Schlüssel: %v", err)
	}
	os.WriteFile(rt, rtb, 0o600)
	os.WriteFile(rt+".sig", rts, 0o600)
	imp, err := repo.Import(src, false)
	if err != nil || len(imp.Resigned) != 1 || imp.Resigned[0] != "1.1.0" || len(imp.Agents) != 1 {
		t.Fatalf("Import mit neu signiertem Laufzeitpaket: %+v %v", imp, err)
	}
	e, err := repo.Envelope(release.KindRuntime, "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.OpenRuntime(newPub, e, "1.1.0"); err != nil {
		t.Fatalf("ausgeliefertes Laufzeit-Manifest: %v", err)
	}
	// Ein zweiter Import ersetzt nichts mehr.
	if imp, err := repo.Import(src, false); err != nil || len(imp.Resigned) != 0 {
		t.Fatalf("erneuter Import: %+v %v", imp, err)
	}
	// Jetzt gilt das abgelegte wieder: ein anders geschriebenes Manifest
	// derselben Version wird nie übernommen.
	if _, err := repo.Import(makeDir(t, newPriv, "0.9.17", "1.1.0"), false); err == nil {
		t.Fatal("gültiges Laufzeit-Manifest überschrieben")
	}
}

// Ein Paket mit anderem Inhalt ersetzt ein altes Manifest nie, auch nach
// einem Schlüsselwechsel nicht.
func TestRuntimeResignRejectsOtherContent(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	resPub, resPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: oldPub, Reserve: resPub}
	if _, err := repo.Import(makeDir(t, oldPriv, "0.9.15", "1.1.0"), false); err != nil {
		t.Fatal(err)
	}
	src := makeDir(t, newPriv, "0.9.16", "1.1.0")
	addKeyChange(t, src, oldPub, newPub, resPriv)
	// Laufzeitpaket mit anderem Zip, Agent passend dazu, alles neu signiert.
	zp := filepath.Join(src, release.RuntimeFile("1.1.0"))
	zb, _ := os.ReadFile(zp)
	zb = append(zb, 0)
	os.WriteFile(zp, zb, 0o600)
	for _, kind := range []string{release.KindRuntime, release.KindAgent} {
		ver := "0.9.16"
		if kind == release.KindRuntime {
			ver = "1.1.0"
		}
		name := filepath.Join(src, release.ManifestFile(kind, ver))
		b, _ := os.ReadFile(name)
		var v map[string]any
		json.Unmarshal(b, &v)
		if kind == release.KindRuntime {
			v["size"], v["sha256"] = len(zb), sum(zb)
		} else {
			r := v["runtime"].(map[string]any)
			r["zip_sha256"] = sum(zb)
		}
		b, _ = json.Marshal(v)
		os.WriteFile(name, b, 0o600)
		os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(newPriv, b)), 0o600)
	}
	if _, err := repo.Import(src, false); err == nil || !strings.Contains(err.Error(), "anderen Inhalt") {
		t.Fatalf("anderes Laufzeitpaket unter derselben Version: %v", err)
	}
	e, _ := repo.Envelope(release.KindRuntime, "1.1.0")
	if _, err := release.OpenRuntime(oldPub, e, "1.1.0"); err != nil {
		t.Fatalf("altes Manifest verändert: %v", err)
	}
}

// FormerKeys nennt nach einem Wechsel den eingebauten Schlüssel, vorher
// nichts; der geltende ist nie dabei.
func TestFormerKeys(t *testing.T) {
	oldPub, _, _ := ed25519.GenerateKey(rand.Reader)
	resPub, resPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: t.TempDir(), Key: oldPub, Reserve: resPub}
	if f := repo.FormerKeys(); len(f) != 0 {
		t.Fatalf("vor dem Wechsel: %d", len(f))
	}
	src := makeDir(t, newPriv, "0.9.16", "1.1.0")
	addKeyChange(t, src, oldPub, newPub, resPriv)
	if _, err := repo.Import(src, false); err != nil {
		t.Fatal(err)
	}
	f := repo.FormerKeys()
	if len(f) != 1 || !f[0].Equal(oldPub) || !repo.CurrentKey().Equal(newPub) {
		t.Fatalf("nach dem Wechsel: %d Schlüssel", len(f))
	}
}
