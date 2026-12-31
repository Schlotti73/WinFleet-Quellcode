package update

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func ref(name string, b []byte) release.FileRef {
	s := sha256.Sum256(b)
	return release.FileRef{File: name, Size: int64(len(b)), SHA256: hex.EncodeToString(s[:])}
}

func signed(t *testing.T, priv ed25519.PrivateKey, v any) ([]byte, []byte) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b, release.EncodeSignature(release.Sign(priv, b))
}

// writePackage legt winfleet-<v>.zip mit einem Server-Manifest in dir ab.
// tamper ändert danach die Windows-Datei im Paket.
func writePackage(t *testing.T, dir string, priv ed25519.PrivateKey, version string, tamper bool) string {
	t.Helper()
	win, lin := []byte("server "+version), []byte("linux "+version)
	sv := release.Server{Kind: release.KindServer, Version: version, Windows: ref(release.ServerFileWindows, win),
		Linux: ref(release.ServerFileLinux, lin), Created: t0}
	man, sig := signed(t, priv, sv)
	if tamper {
		win = []byte("server XXX")
	}
	p := filepath.Join(dir, release.PackageFile(version))
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	name := release.ManifestFile(release.KindServer, version)
	for n, b := range map[string][]byte{release.ServerFileWindows: win, release.ServerFileLinux: lin, name: man, name + ".sig": sig} {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

// writeChannel schreibt die signierte Kanaldatei für das Paket pkg.
func writeChannel(t *testing.T, dir string, priv ed25519.PrivateKey, channel, version, pkg string, created time.Time) {
	t.Helper()
	b, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	r := ref(release.PackageFile(version), b)
	ch := release.Channel{Kind: release.KindChannel, Channel: channel, Version: version, File: r.File,
		URL: "https://example.invalid/" + r.File, Size: r.Size, SHA256: r.SHA256, Created: created, Notes: "Neu: Test"}
	man, sig := signed(t, priv, ch)
	name := release.ChannelFile(channel)
	if err := os.WriteFile(filepath.Join(dir, name), man, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".sig"), sig, 0o600); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) (src, data string, pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	pub, priv = newKey(t)
	return t.TempDir(), t.TempDir(), pub, priv
}

func TestCheckLocalSource(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
	k := &Checker{Data: data, Key: pub, Current: "0.9.16", Now: func() time.Time { return t0 }}
	cfg := Config{Enabled: true, Channel: release.ChannelStable, Source: src}

	st, err := k.Check(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.Available == nil || st.Available.Version != "0.9.17" || st.Contents == nil || !st.Contents.Server {
		t.Fatalf("Stand %+v", st)
	}
	if _, err := os.Stat(PackagePath(data, *st.Available)); err != nil {
		t.Fatal("Paket nicht abgelegt:", err)
	}
	saved, err := LoadStatus(data)
	if err != nil || saved.Available == nil || !saved.CheckedAt.Equal(t0) {
		t.Fatalf("gespeichert %+v, %v", saved, err)
	}
	cont, err := k.Verify(PackagePath(data, *st.Available), *st.Available)
	if err != nil || !cont.Server {
		t.Fatalf("Verify: %+v, %v", cont, err)
	}

	// Gleiche Version wie installiert: nichts verfügbar, Meldung erledigt.
	k.Current = "0.9.17"
	if st, err = k.Check(context.Background(), cfg); err != nil || st.Available != nil {
		t.Fatalf("nach Installation %+v, %v", st, err)
	}
}

func TestCheckRejects(t *testing.T) {
	ctx := context.Background()
	t.Run("fremde Signatur", func(t *testing.T) {
		src, data, pub, _ := setup(t)
		_, other := newKey(t)
		pkg := writePackage(t, src, other, "0.9.17", false)
		writeChannel(t, src, other, release.ChannelStable, "0.9.17", pkg, t0)
		k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
		st, err := k.Check(ctx, Config{Channel: release.ChannelStable, Source: src})
		if !errors.Is(err, release.ErrSignature) || st.Available != nil || st.Error == "" {
			t.Fatalf("%+v, %v", st, err)
		}
	})
	t.Run("veränderte Datei im Paket", func(t *testing.T) {
		src, data, pub, priv := setup(t)
		pkg := writePackage(t, src, priv, "0.9.17", true)
		writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
		k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
		st, err := k.Check(ctx, Config{Channel: release.ChannelStable, Source: src})
		if err == nil || st.Available != nil {
			t.Fatalf("%+v, %v", st, err)
		}
		if _, serr := os.Stat(filepath.Join(Dir(data), release.PackageFile("0.9.17"))); serr == nil {
			t.Fatal("abgelehntes Paket liegt noch da")
		}
	})
	t.Run("anderer Kanal", func(t *testing.T) {
		src, data, pub, priv := setup(t)
		pkg := writePackage(t, src, priv, "0.9.17", false)
		writeChannel(t, src, priv, release.ChannelPreview, "0.9.17", pkg, t0)
		// vorschau.json unter dem Namen aktuell.json
		for _, ext := range []string{"", ".sig"} {
			os.Rename(filepath.Join(src, release.ChannelFile(release.ChannelPreview)+ext), filepath.Join(src, release.ChannelFile(release.ChannelStable)+ext))
		}
		k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
		if _, err := k.Check(ctx, Config{Channel: release.ChannelStable, Source: src}); !errors.Is(err, release.ErrManifest) {
			t.Fatal(err)
		}
	})
	t.Run("ältere Version", func(t *testing.T) {
		src, data, pub, priv := setup(t)
		pkg := writePackage(t, src, priv, "0.9.15", false)
		writeChannel(t, src, priv, release.ChannelStable, "0.9.15", pkg, t0)
		k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
		st, err := k.Check(ctx, Config{Channel: release.ChannelStable, Source: src})
		if err != nil || st.Available != nil {
			t.Fatalf("%+v, %v", st, err)
		}
	})
}

// Eine Kanaldatei, die älter ist als die zuletzt gesehene, ergibt eine
// Warnung; die gesehene bleibt stehen.
func TestCheckOlderChannelWarns(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
	k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
	cfg := Config{Channel: release.ChannelStable, Source: src}
	if _, err := k.Check(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0.Add(-time.Hour))
	st, err := k.Check(context.Background(), cfg)
	if err != nil || st.Warning == "" || !st.Seen[release.ChannelStable].Equal(t0) {
		t.Fatalf("%+v, %v", st, err)
	}
}

func TestOpenLocalPackage(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	k := &Checker{Data: data, Key: pub}
	if c, err := k.OpenLocalPackage(pkg); err != nil || !c.Server || c.Version != "0.9.17" {
		t.Fatalf("%+v, %v", c, err)
	}
	other := filepath.Join(src, "paket.zip")
	os.Rename(pkg, other)
	if _, err := k.OpenLocalPackage(other); err == nil {
		t.Fatal("fremder Dateiname angenommen")
	}
	// Version im Dateinamen passt nicht zum Manifest im Paket.
	renamed := filepath.Join(src, release.PackageFile("0.9.18"))
	os.Rename(other, renamed)
	if _, err := k.OpenLocalPackage(renamed); err == nil {
		t.Fatal("Paket mit falscher Version angenommen")
	}
}

func TestParseSettings(t *testing.T) {
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	c := ParseSettings(nil, "1.0.0")
	if c != DefaultConfig("1.0.0") || !c.Enabled || c.Channel != release.ChannelStable || c.Source != DefaultSource {
		t.Fatalf("Vorgabe %+v", c)
	}
	if c := ParseSettings(nil, "0.9.16"); c.Channel != release.ChannelPreview {
		t.Fatalf("Vorgabe vor 1.0.0: %+v", c)
	}
	c = ParseSettings(map[string]json.RawMessage{SettingEnabled: raw(false), SettingChannel: raw("vorschau"), SettingSource: raw(`\\nas\winfleet`)}, "1.0.0")
	if c.Enabled || c.Channel != release.ChannelPreview || c.Source != `\\nas\winfleet` {
		t.Fatalf("%+v", c)
	}
	c = ParseSettings(map[string]json.RawMessage{SettingChannel: raw("nachts"), SettingSource: raw("http://x/")}, "1.0.0")
	if c.Channel != release.ChannelStable || c.Source != DefaultSource {
		t.Fatalf("Ungültiges übernommen: %+v", c)
	}
}

func TestValidSource(t *testing.T) {
	abs := `C:\Updates`
	if !filepath.IsAbs(abs) {
		abs = "/srv/updates"
	}
	for _, s := range []string{DefaultSource, "https://updates.example.org/winfleet/", `\\nas\winfleet`, abs} {
		if err := ValidSource(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "http://example.org/", "https://user:pw@example.org/", "updates", "https://", "https://x/\"a", strings.Repeat("a", 400)} {
		if ValidSource(s) == nil {
			t.Errorf("%q angenommen", s)
		}
	}
}

func TestSwapAndReady(t *testing.T) {
	data := t.TempDir()
	if s, err := LoadSwap(data); err != nil || s != nil {
		t.Fatalf("ohne Datei: %v, %v", s, err)
	}
	want := Swap{From: "0.9.16", To: "0.9.17", Actor: "admin", Phase: PhaseRunning, Started: t0}
	if err := SaveSwap(data, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSwap(data)
	if err != nil || got == nil || *got != want {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := WriteReady(data, "0.9.17", t0); err != nil {
		t.Fatal(err)
	}
	r, err := LoadReady(data)
	if err != nil || r.Version != "0.9.17" {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestValidateSetting(t *testing.T) {
	ok := map[string]string{SettingEnabled: `false`, SettingChannel: `"vorschau"`, SettingSource: `"\\\\server\\updates"`}
	for k, v := range ok {
		if err := ValidateSetting(k, json.RawMessage(v)); err != nil {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
	bad := map[string]string{SettingEnabled: `"ja"`, SettingChannel: `"beta"`, SettingSource: `"http://x"`, "update.foo": `1`}
	for k, v := range bad {
		if ValidateSetting(k, json.RawMessage(v)) == nil {
			t.Errorf("%s=%s angenommen", k, v)
		}
	}
	if IsSetting("windows") || !IsSetting(SettingSource) {
		t.Error("IsSetting")
	}
}

// Nach einem Schlüsselwechsel sagt die Ablehnung, dass Kanaldatei oder
// Paket mit einem früheren Schlüssel signiert sind. Angenommen wird nichts;
// eine fremde Signatur bleibt „Signatur ungültig“ (VM-Probe H3, 2026-12-21).
func TestFormerKeyExplained(t *testing.T) {
	ctx := context.Background()
	src, data, oldPub, oldPriv := setup(t)
	newPub, _ := newKey(t)
	strangerPub, _ := newKey(t)
	pkg := writePackage(t, src, oldPriv, "0.9.17", false)
	writeChannel(t, src, oldPriv, release.ChannelStable, "0.9.17", pkg, t0)
	cfg := Config{Channel: release.ChannelStable, Source: src}

	k := &Checker{Data: data, Key: newPub, Former: []ed25519.PublicKey{strangerPub, oldPub}, Current: "0.9.16"}
	st, err := k.Check(ctx, cfg)
	if !errors.Is(err, ErrFormerKey) || st.Available != nil || !strings.Contains(st.Error, "früheren Release-Schlüssel") {
		t.Fatalf("Kanaldatei: %+v, %v", st, err)
	}
	if _, err := k.OpenLocalPackage(pkg); !errors.Is(err, ErrFormerKey) || !strings.Contains(err.Error(), "Paket 0.9.17") {
		t.Fatalf("Paket: %v", err)
	}

	// Ohne passenden früheren Schlüssel bleibt es die gewöhnliche Ablehnung.
	k.Former = []ed25519.PublicKey{strangerPub}
	if _, err := k.Check(ctx, cfg); !errors.Is(err, release.ErrSignature) || errors.Is(err, ErrFormerKey) {
		t.Fatalf("fremd: %v", err)
	}
	if _, err := k.OpenLocalPackage(pkg); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("fremdes Paket: %v", err)
	}
}

// Dienst und Menü suchen gleichzeitig: Beide laden nacheinander, keiner
// scheitert, und das Paket ist heil (VM-Probe, 2026-12-30).
func TestCheckConcurrent(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
	defer func(d time.Duration) { searchPoll = d }(searchPoll)
	searchPoll = 2 * time.Millisecond
	cfg := Config{Enabled: true, Channel: release.ChannelStable, Source: src}
	errs := make(chan error, 8)
	for range cap(errs) {
		go func() {
			k := &Checker{Data: data, Key: pub, Current: "0.9.16"}
			st, err := k.Check(context.Background(), cfg)
			if err == nil && st.Available == nil {
				err = errors.New("Paket nicht gemeldet")
			}
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	st, err := LoadStatus(data)
	if err != nil || st.Available == nil || st.Error != "" {
		t.Fatalf("Stand %+v, %v", st, err)
	}
}

// Die zweite Suche wartet, sagt es einmal und endet mit ihrem Kontext, ohne
// den Stand der laufenden anzufassen.
func TestCheckWaits(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
	defer func(d time.Duration) { searchPoll = d }(searchPoll)
	searchPoll = 2 * time.Millisecond
	cfg := Config{Enabled: true, Channel: release.ChannelStable, Source: src}
	unlock, err := LockSearch(data)
	if err != nil {
		t.Fatal(err)
	}
	waits := 0
	k := &Checker{Data: data, Key: pub, Current: "0.9.16", Waiting: func() { waits++ }}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := k.Check(ctx, cfg); !errors.Is(err, context.DeadlineExceeded) || waits != 1 {
		t.Fatalf("%v, gewartet gemeldet: %d", err, waits)
	}
	if _, err := os.Stat(statusPath(data)); !errors.Is(err, os.ErrNotExist) {
		t.Error("Stand trotz fremder Suche geschrieben")
	}
	unlock()
	if st, err := k.Check(context.Background(), cfg); err != nil || st.Available == nil || waits != 1 {
		t.Fatalf("danach %+v, %v, %d", st, err, waits)
	}
}

// Nach Update und Rücksprung fehlt das Paket: Es wird nicht mehr angeboten,
// der Dienst sucht bald neu, und die Suche lädt es wieder.
func TestMissingPackageAfterRollback(t *testing.T) {
	src, data, pub, priv := setup(t)
	pkg := writePackage(t, src, priv, "0.9.17", false)
	writeChannel(t, src, priv, release.ChannelStable, "0.9.17", pkg, t0)
	k := &Checker{Data: data, Key: pub, Current: "0.9.16", Now: func() time.Time { return t0 }}
	cfg := Config{Enabled: true, Channel: release.ChannelStable, Source: src}
	st, err := k.Check(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	soon := t0.Add(time.Hour)
	if st.SearchDue("0.9.16", soon) || !st.SearchDue("0.9.16", t0.Add(Interval)) {
		t.Error("Termin der Suche falsch")
	}
	Cleanup(data, "")
	if st, err = LoadStatus(data); err != nil || st.Available != nil || st.Contents != nil {
		t.Fatalf("fehlendes Paket angeboten: %+v, %v", st, err)
	}
	// Mit der neuen Version ist nichts zu tun, nach dem Rücksprung schon.
	if st.MissingUpdate("0.9.17") != "" || st.SearchDue("0.9.17", soon) {
		t.Error("installiertes Paket gilt als fehlend")
	}
	if st.MissingUpdate("0.9.16") != "0.9.17" || !st.SearchDue("0.9.16", soon) {
		t.Error("fehlendes Paket nicht erkannt")
	}
	if st, err = k.Check(context.Background(), cfg); err != nil || st.Available == nil || st.Missing != "" {
		t.Fatalf("neue Suche %+v, %v", st, err)
	}
	if st, _ = LoadStatus(data); st.Available == nil {
		t.Fatal("Paket nicht wieder da")
	}
}
