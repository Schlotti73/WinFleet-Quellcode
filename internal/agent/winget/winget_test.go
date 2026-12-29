package winget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestSameVersion(t *testing.T) {
	cases := []struct {
		a, b           string
		equal, certain bool
	}{
		{"26.05", "26.05.00.0", true, true},
		{"26.05.00.0", "26.06.00.0", false, true},
		{"1.0", "1", true, true},
		{"0", "0.0.0", true, true},
		{"01.2", "1.2", true, true},
		{"1.10", "1.1", false, true},
		{"1.2.3", "1.2.3.4", false, true},
		{"99999999999999999999.1", "99999999999999999999.1.0", true, true},
		{"Unknown", "Unknown", true, true},
		{"ad 9.8.0", "ad 9.8.0", true, true},
		{"ad 9.8.0", "ad 9.9.0", false, false},
		{"> 1.8.10", "1.8.10", false, false},
		{"Unknown", "1.0", false, false},
		{" 2.0 ", "2.0", true, true},
		{"", "", true, true},
		{"", "1.0", false, false},
	}
	for _, c := range cases {
		eq, cert := SameVersion(c.a, c.b)
		if eq != c.equal || cert != c.certain {
			t.Errorf("SameVersion(%q, %q) = %v, %v; erwartet %v, %v", c.a, c.b, eq, cert, c.equal, c.certain)
		}
	}
}

func readData(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseInventory(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.FixedZone("CET", 3600))
	inv, err := ParseInventory(readData(t, "inventory.json"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !inv.CollectedAt.Equal(now) || inv.CollectedAt.Location() != time.UTC {
		t.Errorf("collected_at = %v", inv.CollectedAt)
	}
	if len(inv.Packages) != 9 {
		t.Fatalf("%d Pakete, erwartet 9 (Eintrag ohne ID fällt weg)", len(inv.Packages))
	}
	byID := map[string]protocol.InventoryPackage{}
	for _, p := range inv.Packages {
		byID[p.ID] = p
	}
	arp := byID[`ARP\Machine\X64\{8A1B5C3D-0000-4F2E-9A11-123456789ABC}`]
	if arp.Name != "Prüfprogramm für Größenänderung – Bürosoftware €" || arp.Source != "" || arp.InstalledVersion != "Unknown" {
		t.Errorf("ARP-Eintrag verfälscht: %+v", arp)
	}
	if byID["Contoso.Widget"].Name != "ウィジェット 試験版" {
		t.Errorf("CJK-Name verfälscht: %q", byID["Contoso.Widget"].Name)
	}
	if n := byID["Fabrikam.Tool"].Name; n != "Fabrikam Tool" {
		t.Errorf("Steuerzeichen nicht bereinigt: %q", n)
	}
	if byID["7zip.7zip"].InstallerType != "msi" || byID["Microsoft.AppInstaller"].InstallerType != "msix" || byID["Git.Git"].InstallerType != "" {
		t.Errorf("Installationstyp: %q %q %q", byID["7zip.7zip"].InstallerType, byID["Microsoft.AppInstaller"].InstallerType, byID["Git.Git"].InstallerType)
	}
	if byID["MSIX\\Microsoft.WindowsAppRuntime.1.6_6000.519.329.0_x64__8wekyb3d8bbwe"].Source != "" {
		t.Error("null als Quelle nicht leer")
	}

	var ids []string
	for _, p := range Upgradable(inv) {
		ids = append(ids, p.ID)
	}
	want := "7zip.7zip,Notepad++.Notepad++,Contoso.Widget,Fabrikam.Tool"
	if strings.Join(ids, ",") != want {
		t.Errorf("Upgradable = %v, erwartet %s (ohne Bad..Id, ohne ARP, ohne MSIX)", ids, want)
	}
	if no := NotUpdatable(inv); len(no) != 1 || no[0].ID != "Microsoft.AppInstaller" {
		t.Errorf("NotUpdatable = %+v", no)
	}
}

func TestParseInventoryTruncatesLongNames(t *testing.T) {
	long := strings.Repeat("ä", 400)
	b, _ := json.Marshal(map[string]any{"packages": []map[string]any{{"id": "A.B", "name": long, "source": "winget", "installed_version": "1"}}})
	inv, err := ParseInventory(b, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(inv.Packages[0].Name)); n != protocol.MaxInventoryField {
		t.Errorf("Name hat %d Zeichen", n)
	}
}

// fakeScripts spielt gespeicherte Antworten von upgrade.ps1 der Reihe nach ab.
type fakeScripts struct {
	t        *testing.T
	answers  []any // []byte oder error
	calls    int
	timeouts []time.Duration
	clock    *fakeClock
	cost     time.Duration // Dauer eines Aufrufs
	perID    map[any]int
}

func (f *fakeScripts) Run(_ context.Context, script string, params any, timeout time.Duration) (runner.Result, error) {
	if script != ps.Upgrade {
		f.t.Fatalf("unerwartetes Skript %s", script)
	}
	p := params.(map[string]any)
	if f.perID == nil {
		f.perID = map[any]int{}
	}
	f.perID[p["id"]]++
	if p["attempt"] != f.perID[p["id"]] {
		f.t.Errorf("attempt = %v, erwartet %d", p["attempt"], f.perID[p["id"]])
	}
	f.timeouts = append(f.timeouts, timeout)
	if f.calls >= len(f.answers) {
		f.t.Fatalf("Versuch %d nicht vorgesehen", f.calls+1)
	}
	a := f.answers[f.calls]
	f.calls++
	if f.clock != nil {
		f.clock.now = f.clock.now.Add(f.cost)
	}
	switch v := a.(type) {
	case error:
		return runner.Result{Stderr: "zeile 1\nletzte Meldung"}, v
	default:
		return runner.Result{Data: v.([]byte)}, nil
	}
}

type fakeClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time { return c.now }
func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

func newEngine(t *testing.T, answers ...any) (*Engine, *fakeScripts, *fakeClock) {
	clock := &fakeClock{now: time.Date(2026, 11, 26, 3, 0, 0, 0, time.UTC)}
	fs := &fakeScripts{t: t, answers: answers, clock: clock, cost: 10 * time.Second}
	e := New(fs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Now, e.Sleep = clock.Now, clock.Sleep
	return e, fs, clock
}

func TestUpgradeOutcomes(t *testing.T) {
	scriptErr := &runner.ScriptError{Message: "kaputt"}
	cases := []struct {
		name     string
		answers  []any
		outcome  string
		errCode  string
		attempts int
		sleeps   int
	}{
		{"erfolg", []any{"attempt-ok.json"}, protocol.OutcomeUpgraded, "", 1, 0},
		{"msi belegt, 2 Wiederholungen", []any{"attempt-msi-busy.json", "attempt-msi-busy.json", "attempt-msi-busy.json"},
			protocol.OutcomeFailed, "install_error", 3, 2},
		{"belegt, dann erfolg", []any{"attempt-msi-busy.json", "attempt-ok.json"}, protocol.OutcomeUpgraded, "", 2, 1},
		{"dauerhafter fehler ohne wiederholung", []any{"attempt-no-installer.json"},
			protocol.OutcomeFailed, "no_applicable_installers", 1, 0},
		{"falscher erfolg wird nicht geglaubt", []any{"attempt-false-ok.json", "attempt-false-ok.json", "attempt-false-ok.json"},
			protocol.OutcomeFailed, protocol.ErrCodeNotApplied, 3, 2},
		{"falscher fehler, version stimmt", []any{"attempt-false-error.json"}, protocol.OutcomeUpgraded, "", 1, 0},
		{"neustart nötig", []any{"attempt-reboot.json"}, protocol.OutcomeRebootRequired, "", 1, 0},
		{"ausnahme des cmdlets", []any{"attempt-exception.json", "attempt-exception.json", "attempt-ok.json"},
			protocol.OutcomeUpgraded, "", 3, 2},
		{"kein update", []any{"attempt-uptodate.json"}, protocol.OutcomeUpToDate, "", 0, 0},
		{"nicht installiert", []any{"attempt-notinstalled.json"}, protocol.OutcomeNotInstalled, "", 0, 0},
		{"nicht aus winget", []any{"attempt-arp.json"}, protocol.OutcomeNotWinget, "", 0, 0},
		{"nach versuch verschwunden", []any{"attempt-gone.json"}, protocol.OutcomeMissingAfter, "", 1, 0},
		{"unklare schreibweise, winget meldet kein update mehr", []any{"attempt-unclear.json"}, protocol.OutcomeUpgraded, "", 1, 0},
		{"unklare schreibweise, update weiter offen", []any{"attempt-unclear-open.json"}, protocol.OutcomeUnclear, "", 1, 0},
		{"unklare schreibweise, danach Unknown", []any{"attempt-unclear-unknown.json"}, protocol.OutcomeUnclear, "", 1, 0},
		{"exitcode 3010, version neu", []any{"attempt-3010.json"}, protocol.OutcomeUpgraded, "", 1, 0},
		{"exitcode 1641, version alt", []any{"attempt-1641-same.json"}, protocol.OutcomeRebootRequired, "", 1, 0},
		{"msix, kein versuch", []any{"attempt-msix.json"}, protocol.OutcomeNotUpdatable, "", 0, 0},
		{"zeitlimit, keine wiederholung", []any{runner.ErrTimeout}, protocol.OutcomeTimeout, protocol.ErrCodeTimeout, 1, 0},
		{"manipulation, keine wiederholung", []any{runner.ErrIntegrity}, protocol.OutcomeFailed, protocol.ErrCodeIntegrity, 1, 0},
		{"skriptfehler, dann erfolg", []any{scriptErr, "attempt-ok.json"}, protocol.OutcomeUpgraded, "", 2, 1},
		{"belegt, dann inzwischen aktuell", []any{"attempt-msi-busy.json", "attempt-uptodate.json"}, protocol.OutcomeUpgraded, "", 1, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var answers []any
			for _, a := range c.answers {
				if s, ok := a.(string); ok {
					answers = append(answers, readData(t, s))
				} else {
					answers = append(answers, a)
				}
			}
			e, fs, clock := newEngine(t, answers...)
			r := e.Upgrade(context.Background(), "7zip.7zip", "")
			if r.Outcome != c.outcome || r.Error != c.errCode || r.Attempts != c.attempts {
				t.Errorf("Ergebnis %+v; erwartet outcome=%s error=%s attempts=%d", r, c.outcome, c.errCode, c.attempts)
			}
			if fs.calls != len(answers) {
				t.Errorf("%d Aufrufe, erwartet %d", fs.calls, len(answers))
			}
			if len(clock.sleeps) != c.sleeps {
				t.Errorf("%d Pausen, erwartet %d", len(clock.sleeps), c.sleeps)
			}
			for _, d := range clock.sleeps {
				if d != DefaultRetryDelay {
					t.Errorf("Pause %s, erwartet %s", d, DefaultRetryDelay)
				}
			}
			if _, err := json.Marshal(r); err != nil {
				t.Error(err)
			}
		})
	}
}

// Exitcode 3010 ohne Flag von winget: Neustart erforderlich, damit der Lauf
// ihn einplant (Pilot 2026-12-19, SSMS 22).
func TestInstallerRebootCodes(t *testing.T) {
	for code, want := range map[uint32]bool{0: false, 3010: true, 1641: true, 1603: false} {
		var out installOut
		if err := json.Unmarshal([]byte(fmt.Sprintf(`{"status":"Ok","installer_error_code":%d,"reboot_required":false}`, code)), &out); err != nil {
			t.Fatal(err)
		}
		if out.RebootRequired != want || out.InstallerErrorCode != code || out.Status != "Ok" {
			t.Errorf("Code %d: %+v", code, out)
		}
	}
	e, _, _ := newEngine(t, readData(t, "attempt-3010.json"))
	r := e.Upgrade(context.Background(), "Microsoft.SQLServerManagementStudio.22", "")
	if r.Outcome != protocol.OutcomeUpgraded || !r.RebootRequired || r.InstallerErrorCode != 3010 {
		t.Errorf("SSMS mit 3010: %+v", r)
	}
	// Unklare Schreibweise, aber aktuell: die Begründung steht im Detail.
	e, _, _ = newEngine(t, readData(t, "attempt-unclear.json"))
	if r := e.Upgrade(context.Background(), "Contoso.Widget", ""); !strings.Contains(r.Detail, "winget meldet kein Update mehr") {
		t.Errorf("Detail: %q", r.Detail)
	}
}

func TestRealVersion(t *testing.T) {
	for v, want := range map[string]bool{"17.12-4": true, "ad 9.8.6": true, "v2.1.0": true, "1.15.0.29830": true,
		"": false, " ": false, "Unknown": false, "unknown": false, "< 1.15.0.29830": false, "> 1.8.10": false} {
		if got := realVersion(v); got != want {
			t.Errorf("realVersion(%q) = %v", v, got)
		}
	}
}

func TestUpgradeReportsDetails(t *testing.T) {
	b := readData(t, "attempt-msi-busy.json")
	e, _, _ := newEngine(t, b, b, b)
	r := e.Upgrade(context.Background(), "7zip.7zip", "")
	if r.Status != "InstallError" || r.InstallerErrorCode != 1618 || r.HResult != -2145844844 ||
		r.FromVersion != "26.05.00.0" || r.ToVersion != "26.05.00.0" || r.Name != "7-Zip 26.05 (x64)" {
		t.Errorf("Angaben fehlen: %+v", r)
	}
	if r.Succeeded() {
		t.Error("Fehlschlag gilt als erledigt")
	}

	e, _, _ = newEngine(t, readData(t, "attempt-ok.json"))
	r = e.Upgrade(context.Background(), "7zip.7zip", "")
	if r.FromVersion != "26.05.00.0" || r.ToVersion != "26.06.00.0" || !r.Succeeded() {
		t.Errorf("%+v", r)
	}

	e, _, _ = newEngine(t, &runner.ScriptError{Message: "kaputt"}, &runner.ScriptError{Message: "kaputt"}, &runner.ScriptError{Message: "kaputt"})
	r = e.Upgrade(context.Background(), "7zip.7zip", "")
	if r.Error != protocol.ErrCodeScript || !strings.Contains(r.Detail, "letzte Meldung") {
		t.Errorf("stderr fehlt im Detail: %+v", r)
	}
}

func TestUpgradePackageTimeoutBudget(t *testing.T) {
	b := readData(t, "attempt-msi-busy.json")
	e, fs, _ := newEngine(t, b, b, b)
	fs.cost = 13 * time.Minute // jeder Versuch dauert lange
	r := e.Upgrade(context.Background(), "7zip.7zip", "")
	// 13 min + 2 min Pause + 13 min = 28 min; für einen dritten Versuch bleibt
	// weniger als eine Minute.
	if r.Outcome != protocol.OutcomeTimeout || fs.calls != 2 {
		t.Errorf("Ergebnis %+v nach %d Versuchen", r, fs.calls)
	}
	if fs.timeouts[0] != DefaultPackageTimeout || fs.timeouts[1] != DefaultPackageTimeout-15*time.Minute {
		t.Errorf("Zeitlimits je Versuch: %v", fs.timeouts)
	}
}

func TestUpgradeExcludedAndInvalid(t *testing.T) {
	e, fs, _ := newEngine(t)
	e.Excluded = func(id string) (bool, string) { return id == "7zip.7zip", "Lizenz" }
	r := e.Upgrade(context.Background(), "7zip.7zip", "7-Zip")
	if r.Outcome != protocol.OutcomeExcluded || r.Reason != "Lizenz" || fs.calls != 0 {
		t.Errorf("%+v", r)
	}
	r = e.Upgrade(context.Background(), "a;b", "")
	if r.Outcome != protocol.OutcomeFailed || r.Error != protocol.ErrCodeInvalidParams || fs.calls != 0 {
		t.Errorf("%+v", r)
	}
}

func TestUpgradeCancelled(t *testing.T) {
	e, _, _ := newEngine(t, readData(t, "attempt-msi-busy.json"))
	ctx, cancel := context.WithCancel(context.Background())
	e.Sleep = func(ctx context.Context, d time.Duration) error { cancel(); return ctx.Err() }
	r := e.Upgrade(ctx, "7zip.7zip", "")
	if r.Error != protocol.ErrCodeInterrupted {
		t.Errorf("%+v", r)
	}
}

func TestUpgradeAllContinuesAfterFailure(t *testing.T) {
	inv, err := ParseInventory(readData(t, "inventory.json"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fail := readData(t, "attempt-no-installer.json")
	ok := readData(t, "attempt-ok.json")
	// 7zip scheitert dauerhaft, die drei anderen gelingen.
	e, fs, _ := newEngine(t, fail, ok, ok, ok)
	var events []protocol.Progress
	ctx := WithReporter(context.Background(), func(p protocol.Progress) { events = append(events, p) })
	res := e.UpgradeAll(ctx, inv)
	if len(res) != 5 || fs.calls != 4 {
		t.Fatalf("%d Ergebnisse, %d Aufrufe (MSIX ohne Aufruf)", len(res), fs.calls)
	}
	last := res[4]
	if last.ID != "Microsoft.AppInstaller" || last.Outcome != protocol.OutcomeNotUpdatable || last.Failed() || last.Succeeded() ||
		last.FromVersion != "1.29.379.0" || last.Attempts != 0 {
		t.Errorf("MSIX-Ergebnis: %+v", last)
	}
	if res[0].Outcome != protocol.OutcomeFailed || res[1].Outcome != protocol.OutcomeUpgraded {
		t.Errorf("%+v", res)
	}
	if res[1].ID != "Notepad++.Notepad++" || res[1].Name != "Notepad++ (64-bit x64)" {
		t.Errorf("Name aus dem Inventar fehlt: %+v", res[1])
	}
	// Fortschritt mit Nummern: 4 Starts (MSIX ohne), 5 Ergebnisse.
	var starts, dones []int
	for _, ev := range events {
		switch ev.Kind {
		case protocol.ProgressPkgStart:
			starts = append(starts, ev.Index)
		case protocol.ProgressPkgDone:
			dones = append(dones, ev.Index)
		default:
			continue
		}
		if ev.Total != 5 {
			t.Errorf("%s: Total %d, erwartet 5", ev.Kind, ev.Total)
		}
	}
	if fmt.Sprint(starts) != "[1 2 3 4]" || fmt.Sprint(dones) != "[1 2 3 4 5]" {
		t.Errorf("Nummern: Starts %v, Ergebnisse %v", starts, dones)
	}
}

func TestSnake(t *testing.T) {
	for in, want := range map[string]string{
		"InstallError": "install_error", "NoApplicableUpgrade": "no_applicable_upgrade",
		"": "install_failed", "Bad Status!": "install_failed", "ok": "ok",
	} {
		if got := snake(in); got != want {
			t.Errorf("snake(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

type fakeSoftware struct {
	seen     map[string]string // Paket-ID -> Kennung des Eintrags
	measured []string
	err      error
}

func (f *fakeSoftware) Annotate(p *protocol.InventoryPackage, id string) {
	f.seen[p.ID] = id
	if id != "" {
		p.Size, p.SizeFrom = 1, protocol.SizeInstaller
	}
}

func (f *fakeSoftware) Measure(_ context.Context, ids []string) (protocol.MeasureData, error) {
	f.measured = ids
	return protocol.MeasureData{Measured: 3}, f.err
}

type oneScript struct{ data []byte }

func (o oneScript) Run(context.Context, string, any, time.Duration) (runner.Result, error) {
	return runner.Result{Data: o.data}, nil
}

// E39: Pakete aus winget bekommen den Registry-Eintrag, den winget selbst
// nennt; zwei Pakete mit demselben Eintrag keinen.
func TestInventorySoftware(t *testing.T) {
	e := New(oneScript{readData(t, "inventory.json")}, nil)
	if _, _, err := e.MeasuredInventory(context.Background()); err == nil {
		t.Error("Messen ohne Registry")
	}
	f := &fakeSoftware{seen: map[string]string{}}
	e.Software = f
	inv, err := e.Inventory(context.Background())
	if err != nil || f.measured != nil {
		t.Fatalf("%v, gemessen %v", err, f.measured)
	}
	const guid = `ARP\Machine\X64\{8A1B5C3D-0000-4F2E-9A11-123456789ABC}`
	for id, want := range map[string]string{"7zip.7zip": `ARP\Machine\X64\{23170F69-40C1-2702-2605-000001000000}`, guid: guid,
		"Git.Git": "", "Notepad++.Notepad++": "", "Contoso.Widget": ""} {
		if got, ok := f.seen[id]; !ok || got != want {
			t.Errorf("%s: %q %v, erwartet %q", id, got, ok, want)
		}
	}
	if len(f.seen) != len(inv.Packages) {
		t.Errorf("%d von %d ergänzt", len(f.seen), len(inv.Packages))
	}
	if _, d, err := e.MeasuredInventory(context.Background()); err != nil || d.Measured != 3 || len(f.measured) != len(inv.Packages) {
		t.Errorf("%+v %v, %d Kennungen", d, err, len(f.measured))
	}
	f.err = errors.New("weg")
	if _, _, err := e.MeasuredInventory(context.Background()); err == nil {
		t.Error("Fehler beim Messen verschluckt")
	}
}
