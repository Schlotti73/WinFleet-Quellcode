package main

// Signieren am Server (E28): nur an der Konsole, mit Warnung und Codewort,
// Schlüssel nur im Arbeitsspeicher, Audit release.sign_on_server und
// dauerhafte Markierung unter WinFleet-Updates. Der Import danach prüft
// Signaturen und Dateien wie bei jedem anderen Release.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
)

// unsignedItem ist ein Manifest ohne gültige Signatur des geltenden
// Schlüssels.
type unsignedItem struct {
	name, kind, version string
	payload             []byte
}

// serverUnsigned sucht Manifeste von Agent, Laufzeitpaket und Setup, die
// noch nicht mit key signiert sind, und prüft ihre Form.
func serverUnsigned(dir string, key []byte) ([]unsignedItem, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []unsignedItem
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".info.json") {
			continue
		}
		kind, version, ok := strings.Cut(strings.TrimSuffix(n, ".json"), "-")
		if !ok || !protocol.ValidVersion(version) {
			continue
		}
		var v interface{ Validate() error }
		switch kind {
		case release.KindAgent:
			v = &release.Agent{}
		case release.KindRuntime:
			v = &release.Runtime{}
		case release.KindSetup:
			v = &release.Setup{}
		default:
			continue // Server-Manifeste signiert nur der Herausgeber
		}
		payload, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		if b, err := os.ReadFile(filepath.Join(dir, n+".sig")); err == nil {
			if sig, err := release.DecodeSignature(b); err == nil && release.Verify(key, release.Envelope{Payload: payload, Signature: sig}) == nil {
				continue
			}
		}
		if err := protocol.DecodeStrict(bytes.NewReader(payload), v); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, unsignedItem{name: n, kind: kind, version: version, payload: payload})
	}
	return out, nil
}

func signOnServer(c *console.IO, data string) error {
	c.Printf("%s\n\n", txtSignWarn)
	if !c.Word("Wer trotzdem hier signieren will, gibt "+txtSignWord+" ein:", txtSignWord) {
		return console.ErrAbort
	}
	dir, err := askPath(c, "Ordner des Releases (von tools/release build, auch hineinziehen)")
	if err != nil {
		return err
	}
	repo := openRepo(data)
	want := repo.CurrentKey()
	if len(want) == 0 {
		return errors.New("kein Release-Schlüssel im Server eingebaut")
	}
	todo, err := serverUnsigned(dir, want)
	if err != nil {
		return err
	}
	if len(todo) == 0 {
		return errors.New("nichts zu signieren: alle Manifeste haben schon eine gültige Signatur (dann reicht „Update aus Datei“ bzw. release import)")
	}
	c.Printf("\nZu signieren:\n")
	for _, it := range todo {
		c.Printf("  %s\n", it.name)
	}
	keyPath, err := askPath(c, "\nSchlüsseldatei (.wfkey, auch hineinziehen)")
	if err != nil {
		return err
	}
	b, err := release.ReadKeyFile(keyPath)
	if err != nil {
		return err
	}
	pub, err := release.KeyFilePublic(b)
	if err != nil {
		return err
	}
	if !pub.Equal(want) {
		return errors.New("diese Schlüsseldatei gehört nicht zum Schlüssel, dem dieser Server vertraut")
	}
	c.Printf("Passwort des Schlüssels: ")
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	c.Printf("\n")
	if err != nil {
		return err
	}
	sk, err := release.DecryptKey(b, pass)
	clear(pass)
	if err != nil {
		return err
	}
	var written []string
	for _, it := range todo {
		p := filepath.Join(dir, it.name+".sig")
		if err := os.WriteFile(p, release.EncodeSignature(release.Sign(sk, it.payload)), 0o644); err != nil {
			release.Wipe(sk)
			removeAll(written)
			return err
		}
		written = append(written, p)
	}
	release.Wipe(sk)
	c.Printf("Signiert, der Schlüssel ist aus dem Speicher gelöscht. Import mit Prüfung:\n\n")

	unlock, err := lockInstall(data)
	if err != nil {
		removeAll(written)
		return err
	}
	defer unlock()
	st, err := openStore(data)
	if err != nil {
		removeAll(written)
		return err
	}
	defer st.Close()
	ctx := context.Background()
	a := cliActorMenu()
	imp, err := importReleaseDir(ctx, st, repo, dir, false, a, os.Stdout)
	if err != nil {
		removeAll(written)
		return fmt.Errorf("Prüfung nach dem Signieren gescheitert, Signaturen wieder entfernt: %w", err)
	}
	names := make([]string, len(todo))
	for i, it := range todo {
		names[i] = it.name
	}
	now := time.Now()
	for _, ag := range imp.Agents {
		if err := repo.MarkServerSigned(releases.ServerSigned{Version: ag.Version, At: now.UTC(), By: a.User}); err != nil {
			return err
		}
	}
	if err := st.Record(ctx, a, "release.sign_on_server", "", "am Server signiert: "+strings.Join(names, ", "), now); err != nil {
		return err
	}
	c.Printf("\nIm Audit-Log vermerkt (release.sign_on_server). Freigeben unter WinFleet-Updates.\n" +
		"Den Stick mit dem Schlüssel jetzt abziehen.\n")
	return nil
}

func removeAll(paths []string) {
	for _, p := range paths {
		os.Remove(p)
	}
}
