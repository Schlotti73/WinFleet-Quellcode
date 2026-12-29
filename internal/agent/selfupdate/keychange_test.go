package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

type keyFetcher struct {
	*fetcher
	changes []release.Envelope
}

func (k *keyFetcher) KeyChanges(context.Context) ([]release.Envelope, error) { return k.changes, nil }

// Ein Schlüsselwechsel mit dem Notfallschlüssel macht ein mit dem neuen
// Schlüssel signiertes Release gültig; danach gilt der alte Schlüssel nicht
// mehr, auch wenn der Server den Wechsel zurückhält (E27).
func TestKeyChange(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	oldPriv := e.priv
	resPub, resPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	kf := &keyFetcher{fetcher: e.fetch}
	e.u.Fetch, e.u.Reserve = kf, resPub

	// Mit dem neuen Schlüssel signiert, aber noch kein Wechsel: abgelehnt
	e.priv = newPriv
	e.publish("0.8.1", []byte("agent 0.8.1"), e.curPin)
	code(t, e.u.Prepare(ctx, protocol.NewID(), "0.8.1"), protocol.ErrCodeSignature)

	// Wechsel, mit dem Hauptschlüssel statt dem Notfallschlüssel signiert: abgelehnt
	k := release.KeyChange{Kind: release.KindKeyChange, Seq: 1, OldKey: hex.EncodeToString(e.u.Key),
		NewKey: hex.EncodeToString(newPub), Created: time.Now().UTC()}
	b, _ := release.Marshal(k)
	kf.changes = []release.Envelope{{Payload: b, Signature: release.Sign(oldPriv, b)}}
	code(t, e.u.Prepare(ctx, protocol.NewID(), "0.8.1"), protocol.ErrCodeSignature)

	// Echter Wechsel: angenommen und gespeichert
	kf.changes = []release.Envelope{{Payload: b, Signature: release.Sign(resPriv, b)}}
	if err := e.u.Prepare(ctx, protocol.NewID(), "0.8.1"); err != nil {
		t.Fatalf("nach dem Wechsel: %v", err)
	}
	got, seq, err := release.LoadKeyState(e.u.Files.KeyState, e.u.Key)
	if err != nil || !got.Equal(newPub) || seq != 1 {
		t.Fatalf("gespeicherter Schlüssel: %v, seq %d", err, seq)
	}

	// Neuer Lauf ohne Wechsel vom Server, Release mit dem alten Schlüssel: abgelehnt
	e2 := newEnv(t)
	e2.u.Files = e.u.Files
	e2.u.Key = e.u.Key
	e2.priv = oldPriv
	e2.u.Fetch, e2.u.Reserve = &keyFetcher{fetcher: e2.fetch}, resPub
	e2.publish("0.8.2", []byte("agent 0.8.2"), e2.curPin)
	// Der vorige Stand aus dem ersten Lauf gehört nicht zu diesem Test.
	removeState(t, e2.u.Files)
	code(t, e2.u.Prepare(ctx, protocol.NewID(), "0.8.2"), protocol.ErrCodeSignature)
}

func removeState(t *testing.T, f Files) {
	t.Helper()
	if err := os.Remove(f.State); err != nil {
		t.Fatal(err)
	}
}
