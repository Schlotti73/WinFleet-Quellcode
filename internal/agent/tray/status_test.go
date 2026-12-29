package tray

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var noon = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // Samstag

func rowText(rows []Row, label string) string {
	for _, r := range rows {
		if r.Label == label {
			return r.Text
		}
	}
	return "(fehlt)"
}

func TestRenderStates(t *testing.T) {
	base := Snapshot{Now: noon, Loc: time.UTC, Version: "0.10.3", Connected: true}
	for _, c := range []struct {
		name  string
		set   func(*Snapshot)
		state string
		short string
	}{
		{"bereit", func(*Snapshot) {}, StateReady, "WinFleet: bereit"},
		{"Neustart", func(s *Snapshot) { s.RebootPending, s.Connected = true, false }, StateReboot, "WinFleet: Windows wartet auf einen Neustart"},
		{"offline", func(s *Snapshot) { s.Connected = false }, StateOffline, "WinFleet: keine Verbindung zum Server"},
		{"Paket", func(s *Snapshot) {
			s.RebootPending = true
			s.Task = &Task{Name: protocol.CmdRunNow, Part: "winget", Package: "Firefox", Index: 3, Total: 7}
		}, StateWorking, "WinFleet: Firefox wird aktualisiert, 3 von 7"},
		{"Sicherung", func(s *Snapshot) {
			s.Backup = Backup{Enabled: true, Running: true, Goal: 100, Remaining: 47 * time.Minute,
				Progress: protocol.BackupProgress{Phase: protocol.BackupPhaseFiles, Volume: "D:", Done: protocol.BackupCount{Bytes: 64}}}
		}, StateWorking, "WinFleet: Sicherung läuft, 64 %, noch etwa 47 Minuten (Laufwerk D:)"},
		{"entfernen", func(s *Snapshot) { s.Task = &Task{Name: protocol.CmdSoftwareRemove, Target: "Altes Programm"} },
			StateWorking, "WinFleet: Altes Programm wird entfernt"},
	} {
		s := base
		c.set(&s)
		got := Render(s)
		if got.State != c.state || got.Short != c.short {
			t.Errorf("%s: %s / %q, erwartet %s / %q", c.name, got.State, got.Short, c.state, c.short)
		}
	}
}

func TestRenderRows(t *testing.T) {
	s := Snapshot{Now: noon, Loc: time.UTC, Version: "0.10.3", Connected: true,
		LastRun:    &LastRun{ID: "a", Started: noon.Add(-25 * time.Hour), Finished: noon.Add(-24 * time.Hour), Error: "timeout"},
		NextWindow: noon.Add(15 * time.Hour),
		Backup: Backup{Enabled: true, LastDone: noon.Add(-72 * time.Hour), Last: noon.Add(-2 * time.Hour), LastStatus: "window_end",
			Next: noon.Add(72 * time.Hour)}}
	got := Render(s)
	for label, want := range map[string]string{
		"Laufende Aufgabe":           "keine",
		"Letzter Lauf":               "gestern 12:00, nicht alles hat geklappt",
		"Letzte Sicherung":           "Mi 23.12. 12:00; letzter Versuch heute 10:00, wird im nächsten Fenster fortgesetzt",
		"Nächstes Wartungsfenster":   "morgen 03:00",
		"Nächstes Sicherungsfenster": "Di 29.12. 12:00",
		"Neustart":                   "nicht nötig",
		"Verbindung zum Server":      "in Ordnung",
		"Version":                    "0.10.3",
	} {
		if x := rowText(got.Rows, label); x != want {
			t.Errorf("%s: %q, erwartet %q", label, x, want)
		}
	}
	// Ohne Sicherungs-Policy steht nichts von einer Sicherung da.
	s.Backup = Backup{}
	if b, _ := json.Marshal(Render(s)); strings.Contains(string(b), "icherung") {
		t.Errorf("Sicherung ohne Policy erwähnt: %s", b)
	}
}

// Die Alltagssicht nennt nie Pfade und keine Fehlercodes, auch wenn Quellen
// sie enthalten.
func TestBasicHasNoPaths(t *testing.T) {
	bad := `C:\Users\martin\geheim`
	var all []Snapshot
	for _, name := range []protocol.Name{protocol.CmdRunNow, protocol.CmdWingetUpgrade, protocol.CmdSoftwareRemove, protocol.CmdWUInstall} {
		all = append(all, Snapshot{Task: &Task{Name: name, Target: bad, Package: bad, Part: bad, Index: 1, Total: 2}})
	}
	for _, phase := range []string{protocol.BackupPhaseCount, protocol.BackupPhaseFiles, protocol.BackupPhaseCommit, bad} {
		all = append(all, Snapshot{Backup: Backup{Enabled: true, Running: true, Goal: 10, LastStatus: bad, Last: noon,
			Progress: protocol.BackupProgress{Phase: phase, Volume: bad, Done: protocol.BackupCount{Bytes: 5}}}})
	}
	for i, s := range all {
		s.Now, s.Loc = noon, time.UTC
		s.LastRun = &LastRun{Started: noon, Finished: noon, Error: "still_there", Detail: bad}
		s.Programs, s.Windows, s.Log = []string{bad}, []string{bad}, []string{bad}
		s.Defender = &protocol.DefenderStatus{UpdateError: bad}
		b, err := json.Marshal(Render(s))
		if err != nil {
			t.Fatal(err)
		}
		if x := string(b); strings.Contains(x, "geheim") || strings.Contains(x, `\\`) || strings.Contains(x, "still_there") {
			t.Errorf("Fall %d verrät zu viel: %s", i, x)
		}
	}
}

type execFunc func(ctx context.Context, c protocol.Command, params any) jobs.Outcome

func (f execFunc) Execute(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
	return f(ctx, c, params)
}

func collector(t *testing.T, now *time.Time) *Collector {
	t.Helper()
	c := &Collector{Path: filepath.Join(t.TempDir(), "state", "tray.json"), Version: "0.10.3", Now: func() time.Time { return *now }, Loc: time.UTC}
	c.Open()
	return c
}

func TestCollectorTask(t *testing.T) {
	now := noon
	c := collector(t, &now)
	c.Inventory = func() protocol.Inventory {
		return protocol.Inventory{Packages: []protocol.InventoryPackage{{ID: `ARP\Machine\X64\Alt_is1`, Name: "Alt"}}}
	}
	c.Contact(true)
	run := func(cmd protocol.Command, params any, mid func(), out jobs.Outcome, ctx context.Context) {
		c.Watch(execFunc(func(context.Context, protocol.Command, any) jobs.Outcome { mid(); return out })).Execute(ctx, cmd, params)
	}
	remove := &protocol.SoftwareRemoveParams{Entry: `ARP\Machine\X64\Alt_is1`}
	run(protocol.Command{ID: "1", Name: protocol.CmdSoftwareRemove}, remove, func() {
		if s := c.Status(); s.Short != "WinFleet: Alt wird entfernt" {
			t.Errorf("Kurzzeile %q", s.Short)
		}
	}, jobs.Outcome{Status: protocol.AckDone}, t.Context())
	unknown := &protocol.SoftwareRemoveParams{Entry: `ARP\Machine\X64\Neu_is1`}
	run(protocol.Command{ID: "2", Name: protocol.CmdSoftwareRemove}, unknown, func() {
		if s := c.Status(); s.Short != "WinFleet: Ein Programm wird entfernt" {
			t.Errorf("Kurzzeile %q", s.Short)
		}
	}, jobs.Outcome{Status: protocol.AckDone}, t.Context())

	// Ein Lauf bleibt über einen Neustart des Dienstes derselbe.
	cmd := protocol.Command{ID: "lauf", Name: protocol.CmdRunNow}
	ctx, cancel := context.WithCancel(t.Context())
	run(cmd, &protocol.RunNowParams{}, func() {
		c.Progress(protocol.Progress{Kind: protocol.ProgressPartStart, Part: "winget"})
		c.Progress(protocol.Progress{Kind: protocol.ProgressPkgStart, Package: "Mozilla.Firefox", Name: "Firefox", Index: 3, Total: 7})
		if s := c.Status(); s.Short != "WinFleet: Firefox wird aktualisiert, 3 von 7" || rowText(s.Rows, "Letzter Lauf") != "läuft gerade" {
			t.Errorf("Lauf: %+v", s)
		}
		cancel()
	}, jobs.Outcome{Status: protocol.AckFailed, Error: "interrupted"}, ctx)
	again := &Collector{Path: c.Path, Now: c.Now, Loc: time.UTC}
	again.Open()
	if s := rowText(again.Status().Rows, "Letzter Lauf"); s != "heute 12:00, unterbrochen" {
		t.Errorf("nach dem Abbruch: %q", s)
	}
	c = again
	now = now.Add(time.Hour)
	run(cmd, &protocol.RunNowParams{}, func() {}, jobs.Outcome{Status: protocol.AckDone}, t.Context())
	if s := rowText(c.Status().Rows, "Letzter Lauf"); s != "heute 13:00, erfolgreich" {
		t.Errorf("nach dem Ende: %q", s)
	}
}

func TestCollectorConnection(t *testing.T) {
	now := noon
	c := collector(t, &now)
	if s := c.Status(); s.State != StateOffline {
		t.Errorf("ohne Kontakt: %s", s.State)
	}
	c.Contact(true)
	c.Contact(false) // kurz weg, etwa ein Server-Update
	now = now.Add(time.Minute)
	if s := c.Status(); s.State != StateReady {
		t.Errorf("nach einer Minute: %s", s.State)
	}
	now = now.Add(offlineAfter)
	if s := c.Status(); s.State != StateOffline || rowText(s.Rows, "Verbindung zum Server") != "keine, zuletzt heute 12:00" {
		t.Errorf("danach: %+v", s)
	}
	c.Contact(true)
	if s := c.Status(); s.State != StateReady {
		t.Errorf("wieder da: %s", s.State)
	}
}

func TestCollectorRemaining(t *testing.T) {
	now := noon
	c := collector(t, &now)
	b := Backup{Enabled: true, Running: true, Goal: 10000, Progress: protocol.BackupProgress{Phase: protocol.BackupPhaseFiles}}
	c.Backup = func() Backup { return b }
	for i := range 40 {
		now = noon.Add(time.Duration(i) * 5 * time.Second)
		b.Progress.Done.Bytes = int64(i) * 50 // 10 Byte je Sekunde
		r := c.snapshot().Backup.Remaining
		switch {
		case i < 24 && r != 0:
			t.Fatalf("Restzeit schon nach %d s", i*5)
		case i >= 24 && r.Round(time.Millisecond) != time.Duration(10000-i*50)*time.Second/10:
			t.Fatalf("Schritt %d: Restzeit %s", i, r)
		}
	}
}

func TestCollectorDetails(t *testing.T) {
	now := noon
	c := collector(t, &now)
	c.LogPath = filepath.Join(t.TempDir(), "agent.log")
	os.WriteFile(c.LogPath, []byte(strings.Repeat("alt\n", 20000)+"vorletzte\nletzte\n"), 0o600)
	pol := protocol.DefaultPolicy()
	pol.Exclusions = []protocol.Exclusion{{Kind: protocol.ExclusionPackage, Target: "B.B", Source: protocol.SourceGlobal}}
	c.Policy = func() protocol.Policy { return pol }
	c.Inventory = func() protocol.Inventory {
		p := func(id string) protocol.InventoryPackage {
			return protocol.InventoryPackage{ID: id, Name: id, Source: protocol.SourceWinget, UpdateAvailable: true, AvailableVersion: "2"}
		}
		return protocol.Inventory{Packages: []protocol.InventoryPackage{p("A.A"), p("B.B")}}
	}
	if s := c.Status(); s.Details != nil || s.Log != nil {
		t.Errorf("Einzelheiten ohne Einstellung: %+v", s)
	}
	pol.Tray = protocol.TrayBasic
	if s := c.Status(); s.Details != nil || s.Log != nil {
		t.Errorf("Einzelheiten in der Alltagssicht: %+v", s)
	}
	pol.Tray = protocol.TrayDetails
	s := c.Status()
	if x := rowText(s.Details, "Offene Programm-Updates"); x != "A.A 2" {
		t.Errorf("Programme: %q", x)
	}
	if len(s.Log) != logLines || s.Log[logLines-1] != "letzte" {
		t.Errorf("Log: %d Zeilen, %q", len(s.Log), s.Log)
	}
}
