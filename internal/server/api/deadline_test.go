package api_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Abgleich und Abschluss dürfen länger dauern als das Zeitlimit des Ports.
// Im Pilot brach der Server so den Abschluss der ersten großen Sicherung ab.
// Der Test braucht den echten http.Server: Nur über HTTP/2 beendet das
// Zeitlimit auch den Kontext der Anfrage.
func TestBackupStepsOutliveWriteTimeout(t *testing.T) {
	const limit = 500 * time.Millisecond
	e := newBackupEnv(t)
	var slow atomic.Bool
	e.bk.Now = func() time.Time {
		if slow.Load() {
			time.Sleep(2 * limit)
		}
		return e.clock.now()
	}
	chain, key, err := e.ca.ServerCert([]string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := e.api.HTTPServer("", e.api.TLSConfig(chain, key))
	srv.WriteTimeout = limit
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })

	first, pc := e.pcClient(true)
	id := *first.Identity()
	id.ServerURL = "https://" + ln.Addr().String()
	c, err := client.New(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)

	ctx := context.Background()
	r, err := begin(t, c)
	if err != nil {
		t.Fatal(err)
	}
	data := chunks(t, protocol.BackupChunkData, randomBytes(1<<20, 3))
	snap, _ := backup.NewID()
	man, _ := manifestChunks(t, pc, snap, data, 1<<20)
	if _, err := c.BackupPack(ctx, r.RunID, packBytes(t, append(data, man...))); err != nil {
		t.Fatal(err)
	}
	slow.Store(true)
	if _, err := c.BackupHave(ctx, r.RunID, hexes(data)); err != nil {
		t.Errorf("Abgleich: %v", err)
	}
	got, err := c.BackupCommit(ctx, r.RunID, protocol.BackupCommitRequest{Manifest: hexes(man)})
	if err != nil || got.Snapshot != snap.String() {
		t.Fatalf("Abschluss: %+v %v", got, err)
	}
}
