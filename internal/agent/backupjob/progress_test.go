package backupjob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// TestCountMatchesRun hält das Zählen und den Lauf zusammen: Vor der ersten
// Sicherung nennt count genau das, was danach im Stand liegt.
func TestCountMatchesRun(t *testing.T) {
	e := newTestEnv(t)
	marker := []byte("nicht sichern")
	sum := sha256.Sum256(marker)
	write(t, e.root, `Users\anna\gross.bin`, randomData(3<<20, 1))
	write(t, e.root, `Users\anna\klein.txt`, []byte("hallo"))
	write(t, e.root, `Users\anna\leer.txt`, nil)
	write(t, e.root, `Users\anna\AppData\Local\Temp\weg.tmp`, []byte("temp"))
	write(t, e.root, `Users\anna\film.iso`, []byte("iso"))
	write(t, e.root, `Spiele\spiel.exe`, []byte("spiel"))
	write(t, e.root, `Windows\notepad.exe`, []byte("np"))
	write(t, e.root, `pagefile.sys`, []byte("pf"))
	write(t, e.root, `Bestaetigt\daten.bin`, []byte("ausgenommen"))
	write(t, e.root, `Bestaetigt\`+MarkerName, marker)
	write(t, e.root, `Offen\daten.bin`, []byte("noch gesichert"))
	write(t, e.root, `Offen\`+MarkerName, marker)
	if err := os.Link(filepath.Join(e.root, `Users\anna\klein.txt`), filepath.Join(e.root, `Users\anna\zweiter-name.txt`)); err != nil {
		t.Fatal(err)
	}
	e.setPolicy(func(p *protocol.BackupPolicy) {
		p.Rules = []string{`*.iso`, `\Spiele`}
		p.Markers = []protocol.Marker{{Volume: testGUID, Path: `\Bestaetigt`, SHA256: hex.EncodeToString(sum[:])}}
	})
	e.prog = &Progress{}
	r1 := e.mustRun("")
	p := e.prog.Get()
	if p.Phase != protocol.BackupPhaseCommit || p.Total != r1.Report.Saved || p.Done != p.Total || p.Read != r1.Report.Read.Bytes || p.Total.Files == 0 {
		t.Fatalf("Fortschritt %+v, gesichert %+v, gelesen %+v", p, r1.Report.Saved, r1.Report.Read)
	}

	// Mit Stand beim Server zählt der Lauf nicht vorher; übernommene
	// Dateien sind erledigt, aber nicht gelesen.
	e.prog = &Progress{}
	r2 := e.mustRun(r1.ManifestSHA256)
	if p := e.prog.Get(); p.Total.Files != 0 || p.Done != r2.Report.Saved || p.Read != 0 {
		t.Errorf("zweiter Lauf: %+v, gesichert %+v", p, r2.Report.Saved)
	}

	// Fehlende Chunks: Die erneut gelesene Datei zählt nicht doppelt.
	for _, h := range e.srv.paths()[`Users\anna\klein.txt`].Chunks {
		delete(e.srv.own, h)
	}
	e.prog = &Progress{}
	r3 := e.mustRun(r2.ManifestSHA256)
	if p := e.prog.Get(); r3.Report.Reread != 1 || p.Done != r3.Report.Saved || p.Read != 5 {
		t.Errorf("erneutes Lesen: %+v, Bericht %+v", p, r3.Report)
	}
}

// Das Zählen hört auf Stop und auf das Ende des Dienstes.
func TestCountStops(t *testing.T) {
	e := newTestEnv(t)
	write(t, e.root, `a\b.txt`, []byte("x"))
	job := func(stop func() string) *Job {
		return &Job{Server: e.srv, Run: protocol.BackupBeginResponse{RunID: "lauf"}, PC: e.pc, Policy: e.pol, FS: WinFS{}, State: e.state,
			Volumes: []Volume{{GUID: testGUID, Label: "T:", Drive: 'T', Root: `\\?\` + e.root}}, Match: MatchConfig{SystemDrive: 'T'},
			Created: e.now, Now: time.Now, Stop: stop, Progress: &Progress{}}
	}
	_, err := job(func() string { return "battery" }).Execute(context.Background())
	var se *StopError
	if !errors.As(err, &se) || se.Reason != "battery" {
		t.Errorf("Stop: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := job(nil).Execute(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Dienstende: %v", err)
	}
	if len(e.srv.own) != 0 {
		t.Error("beim Zählen hochgeladen")
	}
}
