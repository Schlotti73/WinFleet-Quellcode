package backupjob

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// slowServer braucht für jeden Pack eine feste Zeit, wie eine langsame Platte.
type slowServer struct {
	*fakeServer
	delay time.Duration
}

func (s *slowServer) BackupPack(ctx context.Context, run string, b []byte) (protocol.BackupPackResponse, error) {
	time.Sleep(s.delay)
	return s.fakeServer.BackupPack(ctx, run, b)
}

// TestSpeed misst einen ersten Lauf, nur mit WINFLEET_SPEED=<ms je Pack>.
// Die Dateien sind neu, damit der Virenscanner sie wie in einem echten
// ersten Lauf prüft.
func TestSpeed(t *testing.T) {
	ms, err := strconv.Atoi(os.Getenv("WINFLEET_SPEED"))
	if err != nil {
		t.Skip("nur mit WINFLEET_SPEED")
	}
	for _, x := range []struct {
		name  string
		n, sz int
	}{{"klein", 3000, 20 << 10}, {"groß", 6, 40 << 20}} {
		e := newTestEnv(t)
		for i := range x.n {
			write(t, e.root, fmt.Sprintf(`d%02d\f%05d.dll`, i/100, i), randomData(x.sz, uint64(i)))
		}
		j := &Job{Server: &slowServer{e.srv, time.Duration(ms) * time.Millisecond}, Run: protocol.BackupBeginResponse{RunID: "lauf"}, PC: e.pc, Policy: e.pol, FS: WinFS{},
			State: e.state, Volumes: []Volume{{GUID: testGUID, Label: "T:", Drive: 'T', Root: `\\?\` + e.root}}, Match: MatchConfig{SystemDrive: 'T'}, Created: e.now}
		start := time.Now()
		r, err := j.Execute(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		t.Logf("%s: %d Dateien, %.0f MB in %.2f s = %.0f MB/s, %.0f Dateien/s", x.name, r.Report.Read.Files, float64(r.Report.Read.Bytes)/1e6,
			d.Seconds(), float64(r.Report.Read.Bytes)/1e6/d.Seconds(), float64(r.Report.Read.Files)/d.Seconds())
	}
}
