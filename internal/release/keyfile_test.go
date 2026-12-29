package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestKeyFileRoundTrip(t *testing.T) {
	pub, sk, _ := ed25519.GenerateKey(rand.Reader)
	pass := []byte("richtig langes Passwort")
	b, err := EncryptKey(sk, pass)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != keyFileLen {
		t.Fatalf("Länge %d statt %d", len(b), keyFileLen)
	}
	got, err := KeyFilePublic(b)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("öffentlicher Schlüssel aus dem Kopf: %v", err)
	}
	dec, err := DecryptKey(b, pass)
	if err != nil || !dec.Equal(sk) {
		t.Fatalf("entschlüsseln: %v", err)
	}
	Wipe(dec)
	if !dec.Equal(make(ed25519.PrivateKey, len(dec))) {
		t.Error("Wipe hat nicht überschrieben")
	}

	if _, err := DecryptKey(b, []byte("falsches Passwort!!")); !errors.Is(err, ErrKeyPassword) {
		t.Errorf("falsches Passwort: %v", err)
	}
	// Kopf verändert: anderer öffentlicher Schlüssel
	bad := append([]byte(nil), b...)
	bad[keyHeaderLen-1] ^= 1
	if _, err := DecryptKey(bad, pass); !errors.Is(err, ErrKeyPassword) {
		t.Errorf("veränderter Kopf: %v", err)
	}
	// Chiffrat verändert
	bad = append([]byte(nil), b...)
	bad[len(bad)-1] ^= 1
	if _, err := DecryptKey(bad, pass); !errors.Is(err, ErrKeyPassword) {
		t.Errorf("verändertes Chiffrat: %v", err)
	}
	if _, err := DecryptKey(b[:len(b)-1], pass); err == nil {
		t.Error("abgeschnittene Datei angenommen")
	}
}

func TestKeyFileRejects(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := EncryptKey(sk, []byte("kurz")); err == nil {
		t.Error("kurzes Passwort angenommen")
	}
	if _, err := KeyFilePublic([]byte("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")); !errors.Is(err, ErrKeyPEM) {
		t.Errorf("PEM: %v", err)
	}
	if _, err := KeyFilePublic([]byte("irgendwas")); err == nil {
		t.Error("Unsinn angenommen")
	}
	if !IsKeyFileName(`E:\winfleet-release.WFKEY`) || IsKeyFileName("a.key") {
		t.Error("IsKeyFileName")
	}
}

func keyChangeEnv(t *testing.T, reserve ed25519.PrivateKey, k KeyChange) Envelope {
	t.Helper()
	b, err := Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{Payload: b, Signature: Sign(reserve, b)}
}

func TestKeyChangeAdvance(t *testing.T) {
	mainPub, mainSK, _ := ed25519.GenerateKey(rand.Reader)
	resPub, resSK, _ := ed25519.GenerateKey(rand.Reader)
	xPub, _, _ := ed25519.GenerateKey(rand.Reader)
	yPub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	h := hex.EncodeToString
	c1 := keyChangeEnv(t, resSK, KeyChange{Kind: KindKeyChange, Seq: 1, OldKey: h(mainPub), NewKey: h(xPub), Created: now})
	c2 := keyChangeEnv(t, resSK, KeyChange{Kind: KindKeyChange, Seq: 2, OldKey: h(xPub), NewKey: h(yPub), Created: now})

	// Reihenfolge egal, beide Wechsel nacheinander
	cur, seq, rej := Advance(mainPub, 0, resPub, []Envelope{c2, c1})
	if !cur.Equal(yPub) || seq != 2 || rej != 0 {
		t.Fatalf("Kette: seq %d, abgelehnt %d", seq, rej)
	}
	// Schon angewandte Wechsel ändern nichts
	cur, seq, _ = Advance(yPub, 2, resPub, []Envelope{c1, c2})
	if !cur.Equal(yPub) || seq != 2 {
		t.Fatal("erneutes Einspielen änderte den Schlüssel")
	}
	// Mit dem Hauptschlüssel signiert: abgelehnt
	forged := keyChangeEnv(t, mainSK, KeyChange{Kind: KindKeyChange, Seq: 1, OldKey: h(mainPub), NewKey: h(xPub), Created: now})
	cur, seq, rej = Advance(mainPub, 0, resPub, []Envelope{forged})
	if !cur.Equal(mainPub) || seq != 0 || rej != 1 {
		t.Fatal("Wechsel mit Hauptschlüssel angenommen")
	}
	// Wechsel, der nicht vom geltenden Schlüssel ausgeht
	cur, _, rej = Advance(mainPub, 0, resPub, []Envelope{c2})
	if !cur.Equal(mainPub) || rej != 1 {
		t.Fatal("Wechsel von fremdem Schlüssel angenommen")
	}
	// Wechsel auf den Notfallschlüssel selbst
	toRes := keyChangeEnv(t, resSK, KeyChange{Kind: KindKeyChange, Seq: 1, OldKey: h(mainPub), NewKey: h(resPub), Created: now})
	if cur, _, _ := Advance(mainPub, 0, resPub, []Envelope{toRes}); !cur.Equal(mainPub) {
		t.Fatal("Wechsel auf den Notfallschlüssel angenommen")
	}
	// Ein Agent-Manifest, mit dem Notfallschlüssel signiert, ist kein Wechsel
	am := keyChangeEnv(t, resSK, KeyChange{Kind: KindAgent, Seq: 1, OldKey: h(mainPub), NewKey: h(xPub), Created: now})
	if _, err := OpenKeyChange(resPub, am); err == nil {
		t.Fatal("falsche Art angenommen")
	}
}

func TestKeyState(t *testing.T) {
	base, _, _ := ed25519.GenerateKey(rand.Reader)
	x, _, _ := ed25519.GenerateKey(rand.Reader)
	p := filepath.Join(t.TempDir(), "release-key.json")
	k, seq, err := LoadKeyState(p, base)
	if err != nil || !k.Equal(base) || seq != 0 {
		t.Fatalf("ohne Datei: %v", err)
	}
	if err := SaveKeyState(p, x, 3); err != nil {
		t.Fatal(err)
	}
	k, seq, err = LoadKeyState(p, base)
	if err != nil || !k.Equal(x) || seq != 3 {
		t.Fatalf("gespeichert: %v", err)
	}
}
