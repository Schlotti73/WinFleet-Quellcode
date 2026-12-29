// Package releases verwahrt signierte Agent-Releases und Laufzeitpakete im
// Datenordner des Servers und liefert sie an die Agents aus.
//
// Der Server ist nur der Bote: Vertrauen entsteht allein durch die Signatur,
// die jeder Agent selbst prüft. Der Import prüft trotzdem Signatur, Dateien
// und Kopplung, damit Fehler beim Admin auffallen und nicht erst auf den PCs.
//
// Ablage: releases\agent\<version>\{manifest.json, manifest.json.sig,
// winfleet-agent.exe}, releases\runtime\<version>\{…, winfleet-runtime-<v>.zip}
// und releases\setup\<version>\{…, winfleet-agent-<v>.msi}.
//
// Setups bekommen nur Admins über das Webinterface, nie Agents. Weil ein MSI
// auf jedem neuen PC als SYSTEM läuft, gilt für sie dasselbe wie für Updates:
// Der Server liefert nur aus, was zu einem mit dem Offline-Schlüssel
// signierten Manifest passt, und prüft das vor jedem Download erneut.
package releases

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// ErrNotFound: Diese Version liegt nicht vor.
var ErrNotFound = errors.New("Release nicht vorhanden")

const (
	manifestName = "manifest.json"
	sigName      = "manifest.json.sig"
)

// Repo ist die Ablage.
type Repo struct {
	Dir string
	// Key ist der eingebaute Hauptschlüssel; nil heißt: Import nur mit
	// SkipVerify. Nach einem Schlüsselwechsel (E27) prüft der Import gegen
	// den neuen Schlüssel.
	Key ed25519.PublicKey
	// Reserve ist der eingebaute Notfallschlüssel; nil heißt: keine
	// Schlüsselwechsel.
	Reserve ed25519.PublicKey
}

func (r *Repo) dir(kind, version string) (string, error) {
	if !knownKind(kind) || !protocol.ValidVersion(version) {
		return "", ErrNotFound
	}
	return filepath.Join(r.Dir, kind, version), nil
}

func knownKind(kind string) bool {
	return kind == release.KindAgent || kind == release.KindRuntime || kind == release.KindSetup
}

// Envelope liefert das signierte Manifest.
func (r *Repo) Envelope(kind, version string) (release.Envelope, error) {
	var e release.Envelope
	d, err := r.dir(kind, version)
	if err != nil {
		return e, err
	}
	payload, err := os.ReadFile(filepath.Join(d, manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	b, err := os.ReadFile(filepath.Join(d, sigName))
	if err != nil {
		return e, err
	}
	sig, err := release.DecodeSignature(b)
	if err != nil {
		return e, err
	}
	return release.Envelope{Payload: payload, Signature: sig}, nil
}

// File öffnet die Datei eines Releases.
func (r *Repo) File(kind, version string) (*os.File, error) {
	d, err := r.dir(kind, version)
	if err != nil {
		return nil, err
	}
	name := release.AgentFile
	switch kind {
	case release.KindRuntime:
		name = release.RuntimeFile(version)
	case release.KindSetup:
		name = release.SetupFile(version)
	}
	f, err := os.Open(filepath.Join(d, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return f, err
}

// Imported ist das Ergebnis eines Imports.
type Imported struct {
	Agents   []release.Agent
	Runtimes []release.Runtime
	Setups   []release.Setup
	// KeyChanges zählt neu übernommene Schlüsselwechsel.
	KeyChanges int
	// Resigned nennt Laufzeitpakete, deren Manifest nach einem
	// Schlüsselwechsel durch eines mit dem geltenden Schlüssel ersetzt wurde.
	Resigned []string
	Verified bool
	// Skipped nennt, was bewusst nicht übernommen wurde, mit Grund.
	Skipped []string
}

type pending struct {
	kind, version string
	payload, sig  []byte
	file          string // Quelldatei
	missing       bool   // Datei fehlt (nur bei Setups erlaubt)
	agent         release.Agent
	runtime       release.Runtime
	setup         release.Setup
}

// Import liest einen Release-Ordner (aus tools/release build und sign),
// prüft ihn und legt ihn in die Ablage. skipVerify lässt alle Prüfungen
// außer der Form aus; das dient nur VM-Proben, die zeigen, dass der Agent
// falsch signierte oder veränderte Pakete selbst ablehnt.
func (r *Repo) Import(src string, skipVerify bool) (Imported, error) {
	out := Imported{Verified: !skipVerify}
	if !skipVerify && len(r.Key) == 0 {
		return out, errors.New("kein öffentlicher Schlüssel im Server; Import nur mit Prüfung")
	}
	// Schlüsselwechsel zuerst: Ein Ordner darf einen Wechsel und schon mit
	// dem neuen Schlüssel signierte Releases zugleich enthalten.
	n, err := r.importKeyChanges(src)
	if err != nil {
		return out, err
	}
	out.KeyChanges = n
	items, err := scan(src)
	if err != nil {
		return out, err
	}
	if len(items) == 0 {
		if n > 0 {
			return out, nil
		}
		return out, errors.New("keine Manifeste im Ordner")
	}
	// Setups: Fehlt das MSI, bleibt der Import wie ohne Setup. Ohne Prüfung
	// wird nie ein Setup übernommen, denn anders als bei Updates prüft danach
	// kein Agent mehr die Signatur.
	kept := items[:0]
	for _, it := range items {
		switch {
		case it.kind == release.KindSetup && it.missing:
			out.Skipped = append(out.Skipped, fmt.Sprintf("Setup %s: %s fehlt im Ordner", it.version, release.SetupFile(it.version)))
		case it.kind == release.KindSetup && skipVerify:
			out.Skipped = append(out.Skipped, fmt.Sprintf("Setup %s: ohne Prüfung wird kein Setup übernommen", it.version))
		default:
			kept = append(kept, it)
		}
	}
	items = kept
	for i := range items {
		it := &items[i]
		if !skipVerify {
			if err := r.check(it, items); err != nil {
				return out, fmt.Errorf("%s %s: %w", it.kind, it.version, err)
			}
		}
	}
	for _, it := range items {
		added, resigned, err := r.store(it, !skipVerify)
		if err != nil {
			return out, fmt.Errorf("%s %s: %w", it.kind, it.version, err)
		}
		if resigned {
			out.Resigned = append(out.Resigned, it.version)
		}
		if it.kind == release.KindSetup && !added {
			out.Skipped = append(out.Skipped, fmt.Sprintf("Setup %s: schon vorhanden", it.version))
			continue
		}
		switch it.kind {
		case release.KindAgent:
			out.Agents = append(out.Agents, it.agent)
		case release.KindRuntime:
			out.Runtimes = append(out.Runtimes, it.runtime)
		case release.KindSetup:
			out.Setups = append(out.Setups, it.setup)
		}
	}
	return out, nil
}

func (r *Repo) check(it *pending, all []pending) error {
	env := release.Envelope{Payload: it.payload, Signature: it.sig}
	switch it.kind {
	case release.KindRuntime:
		if _, err := release.OpenRuntime(r.CurrentKey(), env, it.version); err != nil {
			return err
		}
		if err := checkFile(it.file, it.runtime.Size, it.runtime.SHA256); err != nil {
			return err
		}
		v, sum, err := release.ZipManifest(it.file)
		if err != nil {
			return err
		}
		if sum != it.runtime.ManifestSHA256 || v != it.runtime.Version {
			return errors.New("Manifest im Laufzeitpaket passt nicht zum signierten Manifest")
		}
	case release.KindAgent:
		if _, err := release.OpenAgent(r.CurrentKey(), env, it.version); err != nil {
			return err
		}
		if err := checkFile(it.file, it.agent.Size, it.agent.SHA256); err != nil {
			return err
		}
		// Das genannte Laufzeitpaket muss im Ordner oder schon in der
		// Ablage liegen und genau passen.
		ref := it.agent.Runtime
		for _, o := range all {
			if o.kind == release.KindRuntime && o.version == ref.Version {
				if o.runtime.Ref() != ref {
					return fmt.Errorf("nennt Laufzeitpaket %s mit anderem Inhalt als im Ordner", ref.Version)
				}
				return nil
			}
		}
		env, err := r.Envelope(release.KindRuntime, ref.Version)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("Laufzeitpaket %s fehlt; erst importieren", ref.Version)
		}
		if err != nil {
			return err
		}
		rt, err := release.OpenRuntime(r.CurrentKey(), env, ref.Version)
		if errors.Is(err, release.ErrSignature) {
			return fmt.Errorf("Laufzeitpaket %s in der Ablage ist mit einem früheren Schlüssel signiert; "+
				"nach einem Schlüsselwechsel das Laufzeitpaket mit ins Release nehmen (tools/release build ohne -no-runtime-package)", ref.Version)
		}
		if err != nil {
			return fmt.Errorf("Laufzeitpaket %s in der Ablage: %w", ref.Version, err)
		}
		if rt.Ref() != ref {
			return fmt.Errorf("nennt Laufzeitpaket %s mit anderem Inhalt als in der Ablage", ref.Version)
		}
	case release.KindSetup:
		if _, err := release.OpenSetup(r.CurrentKey(), env, it.version); err != nil {
			return err
		}
		if err := checkFile(it.file, it.setup.Size, it.setup.SHA256); err != nil {
			return err
		}
		// Das MSI muss genau das Agent-Release gleicher Version enthalten,
		// aus dem Ordner oder schon aus der Ablage.
		for _, o := range all {
			if o.kind == release.KindAgent && o.version == it.version {
				return it.setup.Matches(o.agent)
			}
		}
		env, err := r.Envelope(release.KindAgent, it.version)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("Agent %s fehlt; erst importieren", it.version)
		}
		if err != nil {
			return err
		}
		a, err := release.OpenAgent(r.CurrentKey(), env, it.version)
		if err != nil {
			return fmt.Errorf("Agent %s in der Ablage: %w", it.version, err)
		}
		return it.setup.Matches(a)
	}
	return nil
}

// store kopiert ein Release in die Ablage. Gibt es die Version schon mit
// gleichem Manifest, bleibt sie (added false); mit anderem ist das ein Fehler.
// store legt ein geprüftes Release ab. Eine vorhandene Version wird nie
// überschrieben, mit einer Ausnahme: Nach einem Schlüsselwechsel (E27) gilt
// das Manifest eines schon abgelegten Laufzeitpakets nicht mehr, denn es ist
// mit dem alten Schlüssel signiert. Ein mit dem geltenden Schlüssel geprüftes
// Manifest für genau dasselbe Paket (Version, Größe, SHA-256 von Zip und
// Inhaltsmanifest) ersetzt es dann; das Zip bleibt.
func (r *Repo) store(it pending, verified bool) (added, resigned bool, err error) {
	d, err := r.dir(it.kind, it.version)
	if err != nil {
		return false, false, err
	}
	old, err := r.Envelope(it.kind, it.version)
	if errors.Is(err, ErrNotFound) {
		return true, false, r.place(it, d)
	}
	if err != nil {
		return false, false, err
	}
	if it.kind == release.KindRuntime && verified {
		if _, err := release.OpenRuntime(r.CurrentKey(), old, it.version); errors.Is(err, release.ErrSignature) {
			var prev release.Runtime
			if err := protocol.DecodeStrict(bytes.NewReader(old.Payload), &prev); err != nil {
				return false, false, err
			}
			if prev.Ref() != it.runtime.Ref() || prev.Size != it.runtime.Size || prev.File != it.runtime.File {
				return false, false, errors.New("abgelegtes Laufzeitpaket mit altem Schlüssel hat anderen Inhalt; nichts ersetzt")
			}
			return false, true, r.resign(d, it)
		}
	}
	if bytes.Equal(old.Payload, it.payload) {
		return false, false, nil
	}
	return false, false, errors.New("diese Version gibt es schon mit anderem Inhalt; ein Release wird nie überschrieben")
}

// resign ersetzt Manifest und Signatur eines abgelegten Releases: erst in
// neue Dateien schreiben, dann umbenennen.
func (r *Repo) resign(d string, it pending) error {
	for _, f := range []struct {
		name string
		b    []byte
	}{{manifestName, it.payload}, {sigName, release.EncodeSignature(it.sig)}} {
		tmp := filepath.Join(d, f.name+".neu")
		if err := os.WriteFile(tmp, f.b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(d, f.name)); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

func (r *Repo) place(it pending, d string) error {
	tmp := d + ".neu"
	os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.WriteFile(filepath.Join(tmp, manifestName), it.payload, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, sigName), release.EncodeSignature(it.sig), 0o600); err != nil {
		return err
	}
	if err := copyFile(it.file, filepath.Join(tmp, filepath.Base(it.file))); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d), 0o700); err != nil {
		return err
	}
	if err := os.Rename(tmp, d); err != nil {
		return err
	}
	ok = true
	return nil
}

func scan(dir string) ([]pending, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []pending
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".info.json") {
			continue
		}
		kind, version, ok := strings.Cut(strings.TrimSuffix(n, ".json"), "-")
		if !ok || !knownKind(kind) || !protocol.ValidVersion(version) {
			continue
		}
		it := pending{kind: kind, version: version}
		if it.payload, err = os.ReadFile(filepath.Join(dir, n)); err != nil {
			return nil, err
		}
		if len(it.payload) > release.MaxManifestBytes {
			return nil, fmt.Errorf("%s: Manifest zu groß", n)
		}
		b, err := os.ReadFile(filepath.Join(dir, n+".sig"))
		if err != nil {
			return nil, fmt.Errorf("%s: Signatur fehlt (erst auf dem Offline-Rechner signieren)", n)
		}
		if it.sig, err = release.DecodeSignature(b); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		var v interface{ Validate() error }
		switch kind {
		case release.KindAgent:
			v = &it.agent
		case release.KindRuntime:
			v = &it.runtime
		default:
			v = &it.setup
		}
		if err := protocol.DecodeStrict(bytes.NewReader(it.payload), v); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		var mv, file string
		switch kind {
		case release.KindAgent:
			mv, file = it.agent.Version, it.agent.File
		case release.KindRuntime:
			mv, file = it.runtime.Version, it.runtime.File
		default:
			mv, file = it.setup.Version, it.setup.File
		}
		if mv != version {
			return nil, fmt.Errorf("%s: Dateiname passt nicht zur Version", n)
		}
		it.file = filepath.Join(dir, file)
		if _, err := os.Stat(it.file); err != nil {
			if kind != release.KindSetup {
				return nil, fmt.Errorf("%s: Datei %s fehlt", n, file)
			}
			it.missing = true
		}
		out = append(out, it)
	}
	return out, nil
}

// Setups liefert die Versionen, für die ein Setup in der Ablage liegt.
// Geprüft ist damit noch nichts; das tun Setup und OpenSetup.
func (r *Repo) Setups() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(r.Dir, release.KindSetup))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && protocol.ValidVersion(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Setup liefert das Manifest eines Setups nach Prüfung der Signatur, ohne die
// Datei zu lesen (für die Anzeige).
func (r *Repo) Setup(version string) (release.Setup, error) {
	if len(r.Key) == 0 {
		return release.Setup{}, errors.New("kein öffentlicher Schlüssel im Server")
	}
	env, err := r.Envelope(release.KindSetup, version)
	if err != nil {
		return release.Setup{}, err
	}
	return release.OpenSetup(r.CurrentKey(), env, version)
}

// OpenSetup öffnet das MSI zum Download. Vorher prüft es Signatur, Größe und
// SHA-256 der ganzen Datei; die Datei steht danach wieder am Anfang.
func (r *Repo) OpenSetup(version string) (*os.File, release.Setup, error) {
	s, err := r.Setup(version)
	if err != nil {
		return nil, s, err
	}
	f, err := r.File(release.KindSetup, version)
	if err != nil {
		return nil, s, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err == nil && (n != s.Size || hex.EncodeToString(h.Sum(nil)) != s.SHA256) {
		err = fmt.Errorf("%s weicht vom signierten Manifest ab", s.File)
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, s, err
	}
	return f, s, nil
}

func checkFile(p string, size int64, sum string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != sum {
		return fmt.Errorf("%s weicht vom signierten Manifest ab", filepath.Base(p))
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

const keyChangeDir = "keychange"

// KeyChanges liefert die gespeicherten Schlüsselwechsel für die Agents, in
// der Reihenfolge ihrer Nummer. Jeder Agent prüft sie selbst gegen seinen
// Notfallschlüssel.
func (r *Repo) KeyChanges() ([]release.Envelope, error) {
	dir := filepath.Join(r.Dir, keyChangeDir)
	var out []release.Envelope
	for seq := 1; seq <= release.MaxKeyChanges; seq++ {
		name := filepath.Join(dir, release.KeyChangeFile(seq))
		payload, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(name + ".sig")
		if err != nil {
			return nil, err
		}
		sig, err := release.DecodeSignature(b)
		if err != nil {
			return nil, err
		}
		out = append(out, release.Envelope{Payload: payload, Signature: sig})
	}
	return out, nil
}

// CurrentKey ist der geltende Schlüssel: der eingebaute nach allen gültigen
// gespeicherten Wechseln.
func (r *Repo) CurrentKey() ed25519.PublicKey {
	if len(r.Key) == 0 || len(r.Reserve) == 0 {
		return r.Key
	}
	envs, err := r.KeyChanges()
	if err != nil {
		return r.Key
	}
	k, _, _ := release.Advance(r.Key, 0, r.Reserve, envs)
	return k
}

// FormerKeys liefert die Schlüssel, die vor dem geltenden galten: den
// eingebauten und jeden Zwischenschritt der Schlüsselwechsel. Sie dienen nur
// der Meldung, warum eine Signatur nicht mehr gilt, nie der Prüfung.
func (r *Repo) FormerKeys() []ed25519.PublicKey {
	if len(r.Key) == 0 || len(r.Reserve) == 0 {
		return nil
	}
	envs, err := r.KeyChanges()
	if err != nil {
		return nil
	}
	var out []ed25519.PublicKey
	cur := r.Key
	for i := 1; i <= len(envs); i++ {
		k, _, _ := release.Advance(r.Key, 0, r.Reserve, envs[:i])
		if !k.Equal(cur) {
			out = append(out, cur)
			cur = k
		}
	}
	return out
}

// importKeyChanges übernimmt keychange-<n>.json samt .sig aus src. Nur
// Wechsel, die zum geltenden Schlüssel passen und mit dem Notfallschlüssel
// signiert sind; schon vorhandene müssen gleich sein.
func (r *Repo) importKeyChanges(src string) (int, error) {
	added := 0
	for seq := 1; seq <= release.MaxKeyChanges; seq++ {
		name := release.KeyChangeFile(seq)
		payload, err := os.ReadFile(filepath.Join(src, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return added, err
		}
		if len(r.Reserve) == 0 {
			return added, fmt.Errorf("%s: kein Notfallschlüssel im Server, Schlüsselwechsel nicht möglich", name)
		}
		b, err := os.ReadFile(filepath.Join(src, name+".sig"))
		if err != nil {
			return added, fmt.Errorf("%s: Signatur fehlt", name)
		}
		sig, err := release.DecodeSignature(b)
		if err != nil {
			return added, fmt.Errorf("%s: %w", name, err)
		}
		env := release.Envelope{Payload: payload, Signature: sig}
		k, err := release.OpenKeyChange(r.Reserve, env)
		if err != nil {
			return added, fmt.Errorf("%s: %w", name, err)
		}
		if k.Seq != seq {
			return added, fmt.Errorf("%s: Nummer %d im Manifest", name, k.Seq)
		}
		dst := filepath.Join(r.Dir, keyChangeDir, name)
		if have, err := os.ReadFile(dst); err == nil {
			if !bytes.Equal(have, payload) {
				return added, fmt.Errorf("%s: ein anderer Wechsel mit dieser Nummer ist schon vorhanden", name)
			}
			continue
		}
		envs, err := r.KeyChanges()
		if err != nil {
			return added, err
		}
		if len(envs) != seq-1 {
			return added, fmt.Errorf("%s: vorige Wechsel fehlen", name)
		}
		cur, _, _ := release.Advance(r.Key, 0, r.Reserve, envs)
		if old, _ := release.ParsePublicKey(k.OldKey); !old.Equal(cur) {
			return added, fmt.Errorf("%s: geht nicht vom geltenden Schlüssel aus", name)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return added, err
		}
		if err := os.WriteFile(dst+".sig", b, 0o600); err != nil {
			return added, err
		}
		if err := os.WriteFile(dst, payload, 0o600); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}
