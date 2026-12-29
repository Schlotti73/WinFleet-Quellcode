package release

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// KindKeyChange ist das Manifest „Schlüsselwechsel“ (E27). Nur der
// Notfallschlüssel signiert es; es sagt: Ab jetzt gilt NewKey statt OldKey.
const KindKeyChange = "keychange"

// MaxKeyChanges begrenzt, wie viele Wechsel ein Server ausliefert.
const MaxKeyChanges = 16

// KeyChange ist ein Schlüsselwechsel. Seq zählt ab 1 hoch; ein Agent wendet
// nur Wechsel mit höherem Seq an, deren OldKey sein geltender Schlüssel ist.
// So lässt sich ein alter Wechsel nicht erneut einspielen.
type KeyChange struct {
	Kind    string    `json:"kind"`
	Seq     int       `json:"seq"`
	OldKey  string    `json:"old_key"`
	NewKey  string    `json:"new_key"`
	Created time.Time `json:"created"`
	Notes   string    `json:"notes,omitempty"`
}

// KeyChangeList ist die Antwort des Servers auf /v1/keychanges.
type KeyChangeList struct {
	Changes []Envelope `json:"changes"`
}

// KeyChangeFile ist der Dateiname im Release-Ordner.
func KeyChangeFile(seq int) string { return fmt.Sprintf("%s-%d.json", KindKeyChange, seq) }

// Validate prüft Form und Grenzen.
func (k KeyChange) Validate() error {
	old, errOld := ParsePublicKey(k.OldKey)
	nw, errNew := ParsePublicKey(k.NewKey)
	switch {
	case k.Kind != KindKeyChange:
		return fmt.Errorf("%w: kind %q statt keychange", ErrManifest, clip(k.Kind))
	case k.Seq < 1 || k.Seq > 1000:
		return fmt.Errorf("%w: seq außerhalb der Grenzen", ErrManifest)
	case errOld != nil || errNew != nil:
		return fmt.Errorf("%w: Schlüssel ungültig", ErrManifest)
	case old.Equal(nw):
		return fmt.Errorf("%w: alter und neuer Schlüssel gleich", ErrManifest)
	case k.Created.IsZero():
		return fmt.Errorf("%w: Zeitpunkt fehlt", ErrManifest)
	case len(k.Notes) > maxNotes || !printable(k.Notes):
		return fmt.Errorf("%w: Notiz zu lang oder mit Steuerzeichen", ErrManifest)
	}
	return nil
}

// OpenKeyChange prüft die Signatur gegen den Notfallschlüssel und liest
// danach das Manifest. Ein Wechsel auf den Notfallschlüssel selbst wird
// abgelehnt: Er bliebe sonst der einzige Schlüssel und wäre im Alltag in
// Gebrauch.
func OpenKeyChange(reserve ed25519.PublicKey, e Envelope) (KeyChange, error) {
	var k KeyChange
	if err := Verify(reserve, e); err != nil {
		return k, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(e.Payload), &k); err != nil {
		return k, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if err := k.Validate(); err != nil {
		return k, err
	}
	if nw, _ := ParsePublicKey(k.NewKey); nw.Equal(reserve) {
		return k, fmt.Errorf("%w: Wechsel auf den Notfallschlüssel", ErrManifest)
	}
	return k, nil
}

// Advance wendet Schlüsselwechsel an: in der Reihenfolge von Seq, nur mit
// Seq über seq und nur, wenn OldKey der gerade geltende Schlüssel ist.
// Ungültige oder unpassende Wechsel werden übersprungen und gezählt; ein
// übernommener Server kann so keinen Wechsel erzwingen, höchstens einen
// zurückhalten.
func Advance(cur ed25519.PublicKey, seq int, reserve ed25519.PublicKey, envs []Envelope) (ed25519.PublicKey, int, int) {
	if len(reserve) != ed25519.PublicKeySize || len(envs) > MaxKeyChanges {
		return cur, seq, len(envs)
	}
	var ks []KeyChange
	rejected := 0
	for _, e := range envs {
		k, err := OpenKeyChange(reserve, e)
		if err != nil {
			rejected++
			continue
		}
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b KeyChange) int { return a.Seq - b.Seq })
	for _, k := range ks {
		if k.Seq <= seq {
			continue
		}
		old, _ := ParsePublicKey(k.OldKey)
		if !old.Equal(cur) {
			rejected++
			continue
		}
		cur, _ = ParsePublicKey(k.NewKey)
		seq = k.Seq
	}
	return cur, seq, rejected
}

// KeyState ist der dauerhaft gespeicherte geltende Schlüssel nach einem
// Wechsel. Fehlt die Datei, gilt der eingebaute Hauptschlüssel.
type KeyState struct {
	Key string `json:"key"`
	Seq int    `json:"seq"`
}

// LoadKeyState liest den gespeicherten Schlüssel; ohne Datei liefert es base.
func LoadKeyState(path string, base ed25519.PublicKey) (ed25519.PublicKey, int, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return base, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var st KeyState
	if err := protocol.DecodeStrict(bytes.NewReader(b), &st); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	k, err := ParsePublicKey(st.Key)
	if err != nil || st.Seq < 1 {
		return nil, 0, fmt.Errorf("%s: ungültig", filepath.Base(path))
	}
	return k, st.Seq, nil
}

// SaveKeyState schreibt den geltenden Schlüssel sicher auf die Platte
// (temporäre Datei, Sync, Umbenennen): Ein Stromausfall darf den Wechsel
// nicht verlieren, sonst gälte wieder der alte Schlüssel.
func SaveKeyState(path string, key ed25519.PublicKey, seq int) error {
	b, err := json.Marshal(KeyState{Key: hex.EncodeToString(key), Seq: seq})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
