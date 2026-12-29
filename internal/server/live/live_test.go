package live

import (
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestBroker(t *testing.T) {
	b := New()
	ch, cancel := b.Subscribe("a1")
	other, cancelOther := b.Subscribe("a2")
	defer cancelOther()
	b.AddProgress("a1", protocol.Progress{CommandID: "j1", Seq: 2, Kind: "pkg_done"})
	b.AddProgress("a1", protocol.Progress{CommandID: "j1", Seq: 1, Kind: "pkg_start"})
	b.AddProgress("a1", protocol.Progress{CommandID: "j1", Seq: 1, Kind: "doppelt"})
	// Ein anderer Agent darf nicht in fremde Aufträge schreiben.
	b.AddProgress("a2", protocol.Progress{CommandID: "j1", Seq: 3, Kind: "fremd"})
	ev := b.Progress("j1")
	if len(ev) != 2 || ev[0].Kind != "pkg_start" || ev[1].Kind != "pkg_done" {
		t.Fatalf("%+v", ev)
	}
	select {
	case <-ch:
	default:
		t.Error("keine Benachrichtigung")
	}
	select {
	case <-other:
		t.Error("fremder Agent benachrichtigt")
	default:
	}
	cancel()
	b.Publish("a1") // kein Absturz ohne Abonnenten

	now := time.Now()
	b.now = func() time.Time { return now.Add(7 * time.Hour) }
	b.AddProgress("a1", protocol.Progress{CommandID: "j2", Seq: 1, Kind: "x"})
	if b.Progress("j1") != nil {
		t.Error("alter Auftrag nicht entfernt")
	}
}

func TestSubscribeAll(t *testing.T) {
	b := New()
	all, cancel := b.SubscribeAll()
	b.Publish("a1")
	b.Publish("a2") // fällt mit der ersten zusammen
	select {
	case <-all:
	default:
		t.Fatal("Abo auf alle PCs nicht geweckt")
	}
	select {
	case <-all:
		t.Error("zwei Meldungen statt einer")
	default:
	}
	cancel()
	b.Publish("a1")
	select {
	case <-all:
		t.Error("nach dem Ende des Abos geweckt")
	default:
	}
}
