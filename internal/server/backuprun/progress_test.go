package backuprun

import (
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func files(done, read, total int64) protocol.BackupProgress {
	return protocol.BackupProgress{Phase: protocol.BackupPhaseFiles, Volume: "C:", Done: protocol.BackupCount{Bytes: done},
		Total: protocol.BackupCount{Bytes: total}, Read: read}
}

// Tempo über 2 Minuten, Restzeit erst nach Anlaufzeit, höchstens 99 %.
func TestProgressView(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	r := &run{id: "r", agent: "a", started: t0, first: true}
	r.track.upload(0, 0, t0)

	// Zählen: kein Prozent.
	r.track.report(protocol.BackupProgress{Phase: protocol.BackupPhaseCount, Total: protocol.BackupCount{Files: 5, Bytes: 500}}, at(10))
	if _, ok := r.view(at(10)).Percent(); ok {
		t.Error("Prozent während des Zählens")
	}
	// Lesen: 10 MB/s, davon 4 MB/s hochgeladen, insgesamt 10 GB.
	const mb = 1_000_000
	for s := int64(0); s <= 300; s += 10 {
		r.track.report(files(s*10*mb, s*10*mb, 10_000*mb), at(20+int(s)))
		if s > 0 {
			r.track.upload(40*mb, 20*mb, at(20+int(s)))
		}
		v := r.view(at(20 + int(s)))
		if s < 120 && v.Remaining != 0 {
			t.Fatalf("Restzeit schon nach %d s", s)
		}
	}
	v := r.view(at(320))
	if p, ok := v.Percent(); !ok || p != 30 || v.Estimated {
		t.Errorf("Prozent %d %v, geschätzt %v", p, ok, v.Estimated)
	}
	if v.ReadRate != 10*mb || v.UploadRate < 36*mb/10 || v.UploadRate > 44*mb/10 {
		t.Errorf("Tempo lesen %d, hochladen %d", v.ReadRate, v.UploadRate)
	}
	if v.Remaining != 700*time.Second {
		t.Errorf("Restzeit %s, erwartet 700 s", v.Remaining)
	}
	if v.Uploaded != 1200*mb || v.Stored != 600*mb || v.Volume != "C:" || !v.First {
		t.Errorf("Ansicht %+v", v)
	}
	// Steht der Lauf, fällt das Tempo auf 0, statt den alten Wert zu halten.
	if v := r.view(at(320 + 600)); v.ReadRate != 0 || v.UploadRate != 0 {
		t.Errorf("Tempo im Stillstand: %d, %d", v.ReadRate, v.UploadRate)
	}
	// Mehr als erwartet: höchstens 99.
	r.track.report(files(12_000*mb, 0, 10_000*mb), at(930))
	if p, _ := r.view(at(930)).Percent(); p != 99 {
		t.Errorf("über dem Ziel: %d", p)
	}
	if n := len(r.track.samples); n > 70 {
		t.Errorf("%d Messpunkte behalten", n)
	}
}

// Ohne gezählte Menge gilt die Größe des letzten Stands; ältere Agents
// melden nichts, dort zählt nur der Server.
func TestProgressEstimate(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	r := &run{started: t0, lastSize: 200}
	r.track.upload(0, 0, t0)
	r.track.upload(3000, 0, t0.Add(30*time.Second))
	v := r.view(t0.Add(30 * time.Second))
	if _, ok := v.Percent(); ok || v.Reported || v.UploadRate != 100 {
		t.Errorf("älterer Agent: %+v", v)
	}
	r.track.report(files(50, 10, 0), t0.Add(40*time.Second))
	v = r.view(t0.Add(40 * time.Second))
	if p, ok := v.Percent(); !ok || p != 25 || !v.Estimated || v.Goal != 200 {
		t.Errorf("Schätzung: %d %v %+v", p, ok, v)
	}
}
