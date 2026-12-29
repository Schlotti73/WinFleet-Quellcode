package tasks

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/inventory"
	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// scripts antwortet je Skript mit gespeicherten Daten aus winget/testdata.
type scripts struct {
	t         *testing.T
	inventory []byte
	invErr    error
	upgrades  map[string][]byte // Paket-ID -> Antwort
	calls     []string
}

func (s *scripts) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	switch script {
	case ps.Inventory:
		s.calls = append(s.calls, "inventory")
		return runner.Result{Data: s.inventory, Stderr: "stderr-ende"}, s.invErr
	case ps.Upgrade:
		id := params.(map[string]any)["id"].(string)
		s.calls = append(s.calls, "upgrade "+id)
		b, ok := s.upgrades[id]
		if !ok {
			s.t.Fatalf("Upgrade für %s nicht vorgesehen", id)
		}
		return runner.Result{Data: b}, nil
	}
	s.t.Fatalf("unerwartetes Skript %s", script)
	return runner.Result{}, nil
}

func testdata(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "winget", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newWinget(t *testing.T, s *scripts) (*Winget, *inventory.Store) {
	store, err := inventory.Open(filepath.Join(t.TempDir(), "inventory.json"), quiet)
	if err != nil {
		t.Fatal(err)
	}
	e := winget.New(s, quiet)
	e.Sleep = func(context.Context, time.Duration) error { return nil }
	w := NewWinget(e, store, quiet)
	return w, store
}

func command(t *testing.T, name protocol.Name, params any) (protocol.Command, any) {
	c, err := protocol.NewCommand(protocol.NewID(), name, params, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Validate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

func TestRunNowWingetPart(t *testing.T) {
	ok := testdata(t, "attempt-ok.json")
	s := &scripts{t: t, inventory: testdata(t, "inventory.json"), upgrades: map[string][]byte{
		"7zip.7zip":           testdata(t, "attempt-no-installer.json"), // dauerhaft gescheitert
		"Notepad++.Notepad++": ok,
		"Contoso.Widget":      testdata(t, "attempt-unclear.json"),
		"Fabrikam.Tool":       ok,
	}}
	w, store := newWinget(t, s)
	var events []protocol.Progress
	w.Progress = func(p protocol.Progress) { events = append(events, p) }
	d := New()
	w.Register(d)
	c, p := command(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartReboot, protocol.PartWinget}})
	out := d.Execute(context.Background(), c, p)

	var kinds []string
	for i, e := range events {
		if e.CommandID != c.ID || e.Seq != i+1 || e.At.IsZero() {
			t.Errorf("Meldung %d: %+v", i, e)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("Meldung %d ungültig: %v (%+v)", i, err, e)
		}
		kinds = append(kinds, e.Kind+":"+e.Part+e.Package)
	}
	// Erst die Liste aller Pakete (ab 0.9.4), dann Paket für Paket.
	wantKinds := "part_start:winget,inventory:,pkg_queued:7zip.7zip,pkg_queued:Notepad++.Notepad++,pkg_queued:Contoso.Widget," +
		"pkg_queued:Fabrikam.Tool,pkg_queued:Microsoft.AppInstaller,pkg_start:7zip.7zip,pkg_done:7zip.7zip,pkg_start:Notepad++.Notepad++,pkg_done:Notepad++.Notepad++," +
		"pkg_start:Contoso.Widget,pkg_done:Contoso.Widget,pkg_start:Fabrikam.Tool,pkg_done:Fabrikam.Tool,pkg_done:Microsoft.AppInstaller," +
		"part_done:winget,part_start:reboot,part_done:reboot"
	if got := strings.Join(kinds, ","); got != wantKinds {
		t.Errorf("Meldungen:\n%s\nerwartet\n%s", got, wantKinds)
	}
	if events[8].Outcome != "failed" || events[8].Error != "no_applicable_installers" || events[10].Outcome != "upgraded" {
		t.Errorf("Ergebnisse in den Meldungen: %+v %+v", events[8], events[10])
	}
	if q := events[3]; q.Index != 2 || q.Total != 5 || q.To != "8.9.2" {
		t.Errorf("Liste vorab: %+v", q)
	}

	if out.Status != protocol.AckFailed || out.Error != protocol.ErrCodePackageFailed {
		t.Errorf("Status %s/%s, erwartet failed/package_failed", out.Status, out.Error)
	}
	var data protocol.RunData
	if err := json.Unmarshal(out.Data, &data); err != nil {
		t.Fatal(err)
	}
	// Ohne System (Tests) gibt es keinen Neustartstatus: kein Neustart nötig.
	if data.WU != nil || data.Reboot == nil || data.Reboot.Reboot == nil || data.Reboot.Reboot.State != protocol.RebootNotNeeded {
		t.Errorf("Teile falsch: wu=%+v reboot=%+v", data.WU, data.Reboot)
	}
	if data.Winget == nil || len(data.Winget.Packages) != 5 {
		t.Fatalf("winget-Teil: %+v", data.Winget)
	}
	got := map[string]string{}
	for _, r := range data.Winget.Packages {
		got[r.ID] = r.Outcome
	}
	// Contoso.Widget: Schreibweise "ad 9.8.0" nicht sicher vergleichbar, aber
	// danach kein Update mehr offen, also aktualisiert (seit 0.9.4).
	want := map[string]string{"7zip.7zip": "failed", "Notepad++.Notepad++": "upgraded", "Contoso.Widget": "upgraded", "Fabrikam.Tool": "upgraded",
		"Microsoft.AppInstaller": "not_updatable"}
	for id, o := range want {
		if got[id] != o {
			t.Errorf("%s: %s, erwartet %s", id, got[id], o)
		}
	}
	// Inventar vorher und nachher, dazwischen die vier Upgrades.
	if len(s.calls) != 6 || s.calls[0] != "inventory" || s.calls[5] != "inventory" {
		t.Errorf("Aufrufe: %v", s.calls)
	}
	if store.CollectedAt().IsZero() {
		t.Error("Inventar nicht abgelegt")
	}
	t.Log(out.Detail)
}

func TestRunNowNothingToDo(t *testing.T) {
	s := &scripts{t: t, inventory: []byte(`{"packages":[{"id":"Git.Git","name":"Git","source":"winget","installed_version":"2.56.1","update_available":false}]}`)}
	w, _ := newWinget(t, s)
	d := New()
	w.Register(d)
	c, p := command(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}})
	out := d.Execute(context.Background(), c, p)
	if out.Status != protocol.AckDone || out.Error != "" || len(s.calls) != 1 {
		t.Errorf("%+v, Aufrufe %v", out, s.calls)
	}
}

// Nur ein MSIX-Paket mit Update: kein Versuch, der Lauf gilt als erledigt.
func TestRunNowOnlyMSIX(t *testing.T) {
	s := &scripts{t: t, inventory: []byte(`{"packages":[{"id":"Microsoft.AppInstaller","name":"App Installer","source":"winget",` +
		`"installed_version":"1.29.379.0","available_version":"1.29.380","update_available":true,"installer_type":"msix"}]}`)}
	w, _ := newWinget(t, s)
	d := New()
	w.Register(d)
	c, p := command(t, protocol.CmdRunNow, protocol.RunNowParams{Parts: []protocol.Part{protocol.PartWinget}})
	out := d.Execute(context.Background(), c, p)
	var data protocol.RunData
	json.Unmarshal(out.Data, &data)
	if out.Status != protocol.AckDone || data.Winget == nil || len(data.Winget.Packages) != 1 ||
		data.Winget.Packages[0].Outcome != protocol.OutcomeNotUpdatable {
		t.Errorf("%+v %+v", out, data.Winget)
	}
	t.Log(out.Detail)
}

func TestUpgradeCommandAndScan(t *testing.T) {
	s := &scripts{t: t, inventory: testdata(t, "inventory.json"), upgrades: map[string][]byte{
		"7zip.7zip": testdata(t, "attempt-ok.json"),
	}}
	w, _ := newWinget(t, s)
	d := New()
	w.Register(d)
	c, p := command(t, protocol.CmdWingetUpgrade, protocol.PackageParams{ID: "7zip.7zip"})
	out := d.Execute(context.Background(), c, p)
	var u protocol.UpgradeData
	json.Unmarshal(out.Data, &u)
	if out.Status != protocol.AckDone || u.Package.Outcome != protocol.OutcomeUpgraded || u.Package.ToVersion != "26.06.00.0" {
		t.Errorf("%+v %+v", out, u)
	}

	s.upgrades["7zip.7zip"] = testdata(t, "attempt-notinstalled.json")
	out = d.Execute(context.Background(), c, p)
	if out.Status != protocol.AckFailed || out.Error != protocol.OutcomeNotInstalled {
		t.Errorf("nicht installiert: %+v", out)
	}

	c, p = command(t, protocol.CmdInventoryScan, nil)
	out = d.Execute(context.Background(), c, p)
	var sd protocol.InventoryScanData
	json.Unmarshal(out.Data, &sd)
	if out.Status != protocol.AckDone || sd.Packages != 9 || sd.Winget != 7 || sd.Updates != 4 || sd.NotUpdatable != 1 {
		t.Errorf("%+v %+v", out, sd)
	}

	s.invErr = &runner.ScriptError{Message: "Modul"}
	out = d.Execute(context.Background(), c, p)
	if out.Status != protocol.AckFailed || out.Error != protocol.ErrCodeScript {
		t.Errorf("Skriptfehler: %+v", out)
	}
	s.invErr = runner.ErrIntegrity
	out = d.Execute(context.Background(), c, p)
	if out.Error != protocol.ErrCodeIntegrity {
		t.Errorf("Manipulation: %+v", out)
	}
}

func TestDailyInventory(t *testing.T) {
	s := &scripts{t: t, inventory: testdata(t, "inventory.json")}
	w, store := newWinget(t, s)
	now := time.Now()
	w.Now = func() time.Time { return now }
	w.DailyInventory(context.Background())
	if len(s.calls) != 0 {
		t.Fatal("Inventar direkt nach dem Start")
	}
	now = now.Add(3 * time.Minute)
	w.DailyInventory(context.Background())
	w.DailyInventory(context.Background())
	if len(s.calls) != 1 || store.CollectedAt().IsZero() {
		t.Fatalf("Aufrufe %v", s.calls)
	}
	// Das Inventar trägt die Zeit der Engine (echte Uhr); einen Tag später
	// ist es fällig.
	now = time.Now().Add(25 * time.Hour)
	w.DailyInventory(context.Background())
	if len(s.calls) != 2 {
		t.Errorf("nach einem Tag kein neues Inventar: %v", s.calls)
	}
	// Scheitert es, kommt der nächste Versuch erst nach RetryEvery.
	s.invErr = &runner.ScriptError{Message: "x"}
	now = now.Add(25 * time.Hour)
	w.DailyInventory(context.Background())
	now = now.Add(10 * time.Minute)
	w.DailyInventory(context.Background())
	if len(s.calls) != 3 {
		t.Errorf("Wiederholung zu früh: %v", s.calls)
	}
	now = now.Add(time.Hour)
	w.DailyInventory(context.Background())
	if len(s.calls) != 4 {
		t.Errorf("keine Wiederholung nach einer Stunde: %v", s.calls)
	}
}

// Die Kurzmeldung lässt fehlende Versionen weg statt einer leeren Klammer.
func TestDescribeVersions(t *testing.T) {
	for _, c := range []struct {
		r    protocol.PackageResult
		want string
	}{
		{protocol.PackageResult{ID: "7zip.7zip", Outcome: "installed", ToVersion: "26.06", Attempts: 1}, "7zip.7zip: installed (26.06), 1 Versuch"},
		{protocol.PackageResult{ID: "A.B", Outcome: "upgraded", FromVersion: "1", ToVersion: "2", Attempts: 2}, "A.B: upgraded (1 → 2), 2 Versuche"},
		{protocol.PackageResult{ID: "A.B", Outcome: "uninstalled", FromVersion: "1"}, "A.B: uninstalled (war 1)"},
	} {
		if got := describe(c.r); got != c.want {
			t.Errorf("%q, erwartet %q", got, c.want)
		}
	}
}

// TestKeepAwake: Aufträge, die installieren, halten den PC wach und geben
// ihn am Ende frei (I14); das Inventar nicht. Scheitert das Wachhalten,
// läuft der Auftrag trotzdem.
func TestKeepAwake(t *testing.T) {
	s := &scripts{t: t, inventory: testdata(t, "inventory.json"), upgrades: map[string][]byte{
		"7zip.7zip": testdata(t, "attempt-ok.json"),
	}}
	w, _ := newWinget(t, s)
	held, released := 0, 0
	var failHold bool
	w.Awake = func() (func(), error) {
		if failHold {
			return func() {}, os.ErrPermission
		}
		held++
		return func() { released++ }, nil
	}
	d := New()
	w.Register(d)

	c, p := command(t, protocol.CmdInventoryScan, nil)
	d.Execute(context.Background(), c, p)
	if held != 0 {
		t.Fatalf("Inventar hält wach: %d", held)
	}

	c, p = command(t, protocol.CmdWingetUpgrade, protocol.PackageParams{ID: "7zip.7zip"})
	if out := d.Execute(context.Background(), c, p); out.Status != protocol.AckDone {
		t.Fatalf("%+v", out)
	}
	if held != 1 || released != 1 {
		t.Fatalf("Upgrade: gehalten %d, freigegeben %d", held, released)
	}

	failHold = true
	if out := d.Execute(context.Background(), c, p); out.Status == "" {
		t.Fatalf("ohne Wachhalten kein Ergebnis: %+v", out)
	}
	if held != 1 {
		t.Fatalf("gehalten trotz Fehler: %d", held)
	}
}
