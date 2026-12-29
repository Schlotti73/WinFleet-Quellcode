package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

func newHash() hash.Hash { return sha256.New() }

func parsePub(s string) (ed25519.PublicKey, error) { return release.ParsePublicKey(s) }

func signCmd(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "Pfad zur Schlüsseldatei (.wfkey)")
	pubHex := fs.String("pub", "", "nur VM-Probe: anderer erwarteter öffentlicher Schlüssel (Hex) statt des eingebauten")
	yes := fs.Bool("yes", false, "ohne Rückfrage signieren")
	fs.Parse(args)
	if *keyPath == "" || fs.NArg() != 1 {
		return errors.New("-key und genau ein Release-Ordner nötig")
	}
	dir := fs.Arg(0)
	want, err := expectedKey(*pubHex)
	if err != nil {
		return err
	}
	// Erst prüfen, was zu signieren ist, dann das Passwort abfragen.
	if err := checkComplete(dir); err != nil {
		return err
	}
	todo, err := unsigned(dir, want)
	if err != nil {
		return err
	}
	if len(todo) == 0 {
		fmt.Println("Nichts zu signieren.")
		return verify(dir, want)
	}
	fmt.Println("Zu signieren:")
	for _, it := range todo {
		fmt.Println("  " + it.summary())
	}
	if !*yes && !confirm("Diese Manifeste mit dem Offline-Schlüssel signieren?") {
		return errors.New("abgebrochen")
	}
	key, err := openKey(*keyPath, want, "Release-Schlüssel")
	if err != nil {
		return err
	}
	defer release.Wipe(key)
	if err := signItems(dir, key, todo); err != nil {
		return err
	}
	return verify(dir, want)
}

// unsigned liefert die Manifeste, die noch keine gültige Signatur von want
// haben, nach Prüfung ihrer Dateien.
func unsigned(dir string, want ed25519.PublicKey) ([]item, error) {
	items, err := scan(dir)
	if err != nil {
		return nil, err
	}
	if err := checkSetups(dir, items); err != nil {
		return nil, err
	}
	var todo []item
	for _, it := range items {
		if it.sigErr == nil {
			if err := release.Verify(want, it.envelope()); err == nil {
				continue
			}
		}
		if err := it.checkUnsigned(dir, items); err != nil {
			return nil, fmt.Errorf("%s: %w", it.name, err)
		}
		todo = append(todo, it)
	}
	return todo, nil
}

func signItems(dir string, key ed25519.PrivateKey, todo []item) error {
	for _, it := range todo {
		sig := release.Sign(key, it.payload)
		if err := os.WriteFile(filepath.Join(dir, it.name+".sig"), release.EncodeSignature(sig), 0o644); err != nil {
			return err
		}
		fmt.Printf("signiert: %s\n", it.name)
	}
	return nil
}

func verifyCmd(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubHex := fs.String("pub", "", "anderer öffentlicher Schlüssel (Hex) statt des eingebauten")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("genau ein Release-Ordner nötig")
	}
	want, err := expectedKey(*pubHex)
	if err != nil {
		return err
	}
	return verify(fs.Arg(0), want)
}

// verify prüft Signaturen, Dateien und die Kopplung von Agent und
// Laufzeitpaket, so wie es später der Agent tut.
func verify(dir string, pub ed25519.PublicKey) error {
	items, err := scan(dir)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return errors.New("keine Manifeste gefunden")
	}
	if err := checkSetups(dir, items); err != nil {
		return err
	}
	for _, it := range items {
		if it.sigErr != nil {
			return fmt.Errorf("%s: %w", it.name, it.sigErr)
		}
		switch it.kind {
		case release.KindAgent:
			if _, err := release.OpenAgent(pub, it.envelope(), it.version); err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
		case release.KindRuntime:
			if _, err := release.OpenRuntime(pub, it.envelope(), it.version); err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
		case release.KindSetup:
			if _, err := release.OpenSetup(pub, it.envelope(), it.version); err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
		case release.KindServer:
			if _, err := release.OpenServer(pub, it.envelope(), it.version); err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
		}
		if err := it.checkUnsigned(dir, items); err != nil {
			return fmt.Errorf("%s: %w", it.name, err)
		}
		fmt.Printf("OK  %s\n", it.summary())
	}
	return nil
}

type item struct {
	name, kind, version string
	payload             []byte
	sig                 []byte
	sigErr              error
	agent               release.Agent
	runtime             release.Runtime
	setup               release.Setup
	server              release.Server
}

func (it item) envelope() release.Envelope {
	return release.Envelope{Payload: it.payload, Signature: it.sig}
}

func (it item) summary() string {
	switch it.kind {
	case release.KindAgent:
		return fmt.Sprintf("%s: Agent %s ab %s, %s (%d Byte, %s), Laufzeitpaket %s", it.name, it.agent.Version, it.agent.MinVersion,
			it.agent.File, it.agent.Size, it.agent.SHA256, it.agent.Runtime.Version)
	case release.KindServer:
		return fmt.Sprintf("%s: Server %s, Windows %s (%d Byte), Linux %s (%d Byte)", it.name, it.server.Version,
			it.server.Windows.SHA256, it.server.Windows.Size, it.server.Linux.SHA256, it.server.Linux.Size)
	case release.KindSetup:
		// Den SHA-256 des MSI notiert der Admin als Vergleichswert für die
		// Anzeige im Webinterface (Kurzanleitung).
		return fmt.Sprintf("%s: Setup %s (%d Byte), Agent %s, Laufzeitpaket %s\n      SHA-256 des MSI: %s", it.name, it.setup.File, it.setup.Size,
			it.setup.Version, it.setup.RuntimeVersion, it.setup.SHA256)
	}
	return fmt.Sprintf("%s: Laufzeitpaket %s, %s (%d Byte, %s), PowerShell %s, Modul %s", it.name, it.runtime.Version, it.runtime.File,
		it.runtime.Size, it.runtime.SHA256, it.runtime.PwshVersion, it.runtime.ModuleVersion)
}

// scan liest alle Manifeste eines Release-Ordners, ohne Signaturen zu prüfen.
func scan(dir string) ([]item, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []item
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".info.json") {
			continue
		}
		kind, version, ok := strings.Cut(strings.TrimSuffix(n, ".json"), "-")
		if !ok || (kind != release.KindAgent && kind != release.KindRuntime && kind != release.KindSetup && kind != release.KindServer) ||
			!protocol.ValidVersion(version) {
			continue
		}
		it := item{name: n, kind: kind, version: version}
		if it.payload, err = os.ReadFile(filepath.Join(dir, n)); err != nil {
			return nil, err
		}
		if b, err := os.ReadFile(filepath.Join(dir, n+".sig")); err != nil {
			it.sigErr = errors.New("Signatur fehlt (erst signieren)")
		} else {
			it.sig, it.sigErr = release.DecodeSignature(b)
		}
		var v interface{ Validate() error }
		switch kind {
		case release.KindAgent:
			v = &it.agent
		case release.KindRuntime:
			v = &it.runtime
		case release.KindServer:
			v = &it.server
		default:
			v = &it.setup
		}
		if err := protocol.DecodeStrict(bytes.NewReader(it.payload), v); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if (kind == release.KindAgent && it.agent.Version != version) || (kind == release.KindRuntime && it.runtime.Version != version) ||
			(kind == release.KindSetup && it.setup.Version != version) || (kind == release.KindServer && it.server.Version != version) {
			return nil, fmt.Errorf("%s: Dateiname passt nicht zur Version im Manifest", n)
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// checkUnsigned prüft die Dateien gegen das Manifest und die Kopplung.
func (it item) checkUnsigned(dir string, all []item) error {
	switch it.kind {
	case release.KindAgent:
		if err := checkFile(filepath.Join(dir, it.agent.File), it.agent.Size, it.agent.SHA256); err != nil {
			return err
		}
		for _, o := range all {
			if o.kind == release.KindRuntime && o.version == it.agent.Runtime.Version && o.runtime.Ref() != it.agent.Runtime {
				return fmt.Errorf("Agent nennt ein anderes Laufzeitpaket %s als %s im Ordner", it.agent.Runtime.Version, o.name)
			}
		}
	case release.KindRuntime:
		p := filepath.Join(dir, it.runtime.File)
		if err := checkFile(p, it.runtime.Size, it.runtime.SHA256); err != nil {
			return err
		}
		pin, err := runner.PinFromZip(p)
		if err != nil {
			return err
		}
		if pin.ManifestSHA256 != it.runtime.ManifestSHA256 || pin.Version != it.runtime.Version {
			return errors.New("Manifest im Laufzeitpaket passt nicht")
		}
	case release.KindServer:
		for _, f := range []release.FileRef{it.server.Windows, it.server.Linux} {
			if err := checkFile(filepath.Join(dir, f.File), f.Size, f.SHA256); err != nil {
				return err
			}
		}
	case release.KindSetup:
		if err := checkFile(filepath.Join(dir, it.setup.File), it.setup.Size, it.setup.SHA256); err != nil {
			return err
		}
		for _, o := range all {
			if o.kind == release.KindAgent && o.version == it.setup.Version {
				if err := it.setup.Matches(o.agent); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func checkFile(p string, size int64, sum string) error {
	got, n, err := fileSum(p)
	if err != nil {
		return err
	}
	if n != size || got != sum {
		return fmt.Errorf("%s weicht vom Manifest ab", filepath.Base(p))
	}
	return nil
}
