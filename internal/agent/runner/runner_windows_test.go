package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/runtimepin"
	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Das Laufzeitpaket wird einmal je Testlauf entpackt (aus tools/runtime).
var (
	rtBase string
	rt     *runner.Runtime
	policy secure.Policy
	setup  error
)

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "wus-test")
	if err != nil {
		panic(err)
	}
	setup = prepare(tmp)
	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
}

func prepare(tmp string) error {
	pin, err := runtimepin.Pin()
	if err != nil {
		return err
	}
	zip := filepath.Join("..", "..", "..", "dist", "runtime", "winfleet-runtime-"+pin.Version+".zip")
	if _, err := os.Stat(zip); err != nil {
		return fmt.Errorf("Laufzeitpaket fehlt, erst go run ./tools/runtime -version %s: %w", pin.Version, err)
	}
	policy, err = secure.ForCurrentUser()
	if err != nil {
		return err
	}
	if err := policy.EnsureDir(tmp); err != nil {
		return err
	}
	rtBase = filepath.Join(tmp, "rt")
	rt, err = runner.InstallRuntime(rtBase, zip, pin, policy)
	return err
}

func need(t *testing.T) {
	t.Helper()
	if setup != nil {
		t.Skip(setup)
	}
}

// Testskripte neben der echten lib/Common.ps1.
func testScripts(t *testing.T) fs.FS {
	common, err := fs.ReadFile(ps.FS, "lib/Common.ps1")
	if err != nil {
		t.Fatal(err)
	}
	head := ". (Join-Path $PSScriptRoot 'lib\\Common.ps1')\n"
	return fstest.MapFS{
		"lib/Common.ps1": {Data: common},
		"echo.ps1":       {Data: []byte(head + "Invoke-Main { param($r) @{ text = $r.params.text; ps = $PSVersionTable.PSVersion.ToString(); path = $env:PATH; modpath = $env:PSModulePath } }\n")},
		"marker.ps1":     {Data: []byte(head + "Invoke-Main { param($r) Set-Content -LiteralPath $r.params.path -Value 'lief'; @{} }\n")},
		"noisy.ps1": {Data: []byte(head + `Invoke-Main { param($r)
Write-Host 'host'
Write-Warning 'warnung'
Write-Verbose 'verbose' -Verbose
Write-Information 'info'
@{ value = 42 }
}
`)},
		"fail.ps1":    {Data: []byte(head + "Invoke-Main { param($r) throw 'absichtlich' }\n")},
		"garbage.ps1": {Data: []byte("[Console]::Out.Write('kein json')\n")},
		"twice.ps1":   {Data: []byte("[Console]::Out.Write('{\"ok\":true}{\"ok\":true}')\n")},
		"hang.ps1": {Data: []byte(head + `Invoke-Main { param($r)
$child = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n','600','127.0.0.1' -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $env:TEMP 'ping.txt')
[Console]::Error.WriteLine("child=$($child.Id)")
Start-Sleep -Seconds 600
}
`)},
	}
}

func newRunner(t *testing.T, scripts fs.FS) *runner.Runner {
	t.Helper()
	need(t)
	base := filepath.Join(filepath.Dir(rtBase), "ps-"+strings.ReplaceAll(t.Name(), "/", "_"))
	s, err := runner.PrepareScripts(scripts, base, policy)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(filepath.Dir(rtBase), "tmp")
	os.MkdirAll(tmp, 0o700)
	return &runner.Runner{Runtime: rt, Scripts: s, Checker: policy, Protected: []string{rtBase, base}, TempDir: tmp}
}

func TestEchoUTF8AndEnvironment(t *testing.T) {
	r := newRunner(t, testScripts(t))
	start := time.Now()
	res, err := r.Run(context.Background(), "echo.ps1", map[string]string{"text": "Größe € 日本 \"; calc"}, time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	t.Logf("Lauf %s (davon Start bis Ende %s)", time.Since(start).Round(time.Millisecond), res.Duration.Round(time.Millisecond))
	var got struct{ Text, PS, Path, Modpath string }
	json.Unmarshal(res.Data, &got)
	if got.Text != "Größe € 日本 \"; calc" {
		t.Errorf("Text verfälscht: %q", got.Text)
	}
	if !strings.HasPrefix(got.PS, "7.6.") {
		t.Errorf("falsches PowerShell: %s", got.PS)
	}
	if want := filepath.Join(rt.Dir, "pwsh", "Modules") + ";" + rt.ModulePath(); !strings.EqualFold(got.Modpath, want) {
		t.Errorf("PSModulePath %q, erwartet %q", got.Modpath, want)
	}
	// pwsh stellt seinen eigenen Ordner voran; sonst nur Systemordner.
	sysRoot := os.Getenv("SystemRoot")
	allowed := map[string]bool{
		strings.ToLower(filepath.Join(rt.Dir, "pwsh")):              true,
		strings.ToLower(filepath.Join(sysRoot, "System32")):         true,
		strings.ToLower(sysRoot):                                    true,
		strings.ToLower(filepath.Join(sysRoot, "System32", "Wbem")): true,
	}
	for _, p := range strings.Split(got.Path, ";") {
		if !allowed[strings.ToLower(p)] {
			t.Errorf("PATH enthält %q", p)
		}
	}
}

func TestSelfTestLoadsSignedModuleWithoutNet48(t *testing.T) {
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.SelfTest, map[string]bool{"load_module": true}, 2*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	var got struct {
		PSVersion string `json:"ps_version"`
		Module    struct {
			Version     string `json:"version"`
			SignedFiles int    `json:"signed_files"`
			Framework   string `json:"framework"`
			Cmdlets     int    `json:"cmdlets"`
		} `json:"module"`
	}
	json.Unmarshal(res.Data, &got)
	t.Logf("%s", res.Data)
	if got.Module.Version != "1.29.380" || !strings.HasPrefix(got.Module.Framework, "net8.0") || got.Module.Cmdlets == 0 {
		t.Fatalf("Modul nicht wie erwartet geladen: %+v", got)
	}
}

func TestManipulatedScriptNotExecuted(t *testing.T) {
	r := newRunner(t, testScripts(t))
	marker := filepath.Join(t.TempDir(), "lief.txt")
	path := filepath.Join(r.Scripts.Dir, "marker.ps1")
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append(b, []byte("\nStart-Process calc.exe\n")...), 0o600)
	_, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute)
	if !errors.Is(err, runner.ErrIntegrity) {
		t.Fatalf("manipuliertes Skript: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("manipuliertes Skript wurde ausgeführt")
	}
	// Ein zusätzliches Skript im Ordner fällt ebenso auf.
	os.WriteFile(path, b, 0o600)
	os.WriteFile(filepath.Join(r.Scripts.Dir, "extra.ps1"), []byte("calc"), 0o600)
	if _, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute); !errors.Is(err, runner.ErrIntegrity) {
		t.Fatalf("zusätzliches Skript: %v", err)
	}
	os.Remove(filepath.Join(r.Scripts.Dir, "extra.ps1"))
	if _, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute); err != nil {
		t.Fatalf("nach Wiederherstellung: %v", err)
	}
	if _, err := r.Run(context.Background(), "unbekannt.ps1", nil, time.Minute); !errors.Is(err, runner.ErrIntegrity) {
		t.Fatalf("unbekanntes Skript: %v", err)
	}
}

func TestManipulatedRuntimeNotExecuted(t *testing.T) {
	r := newRunner(t, testScripts(t))
	marker := filepath.Join(t.TempDir(), "lief.txt")
	planted := filepath.Join(rt.Dir, "pwsh", "version.dll")
	os.WriteFile(planted, []byte("MZ"), 0o600)
	defer os.Remove(planted)
	if _, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute); !errors.Is(err, runner.ErrIntegrity) {
		t.Fatalf("untergeschobene DLL: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("trotz untergeschobener DLL ausgeführt")
	}
}

type failingChecker struct{}

func (failingChecker) CheckTree(string) error { return secure.ErrInsecure }

func TestWrongACLNotExecuted(t *testing.T) {
	r := newRunner(t, testScripts(t))
	r.Checker = failingChecker{}
	marker := filepath.Join(t.TempDir(), "lief.txt")
	if _, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute); !errors.Is(err, runner.ErrIntegrity) {
		t.Fatalf("abweichende Rechte: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("trotz abweichender Rechte ausgeführt")
	}
}

// Pilot 2026-12-19: Ein Installer ließ in TEMP eine Datei mit einem
// Callback-ACE (Typ 9) liegen; danach scheiterte jeder Lauf an der Prüfung.
// Der Runner leert TEMP vor der Prüfung.
func TestLeftoverWithCallbackACECleared(t *testing.T) {
	r := newRunner(t, testScripts(t))
	tmp := filepath.Join(filepath.Dir(rtBase), "tmp-callback")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	r.TempDir = tmp
	// Wie im Agent: Die Prüfung umfasst die ganze Ablage samt TEMP.
	r.Protected = []string{filepath.Dir(rtBase)}
	left := filepath.Join(tmp, "temCCD5.tmp")
	if err := os.WriteFile(left, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString(`D:P(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FR;;;WD;(WIN://SYSAPPID Contains "Microsoft.Test"))`)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(left, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if err := policy.Check(left, false); err == nil || !strings.Contains(err.Error(), "ACE-Typ 9") {
		t.Fatalf("Prüfung erkennt den Callback-ACE nicht: %v", err)
	}
	marker := filepath.Join(t.TempDir(), "lief.txt")
	if res, err := r.Run(context.Background(), "marker.ps1", map[string]string{"path": marker}, time.Minute); err != nil {
		t.Fatalf("Lauf trotz geleertem TEMP gescheitert: %v\n%s", err, res.Stderr)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("Rest im TEMP nicht gelöscht: %v", err)
	}
}

func TestHangingScriptKilledWithChildren(t *testing.T) {
	r := newRunner(t, testScripts(t))
	start := time.Now()
	res, err := r.Run(context.Background(), "hang.ps1", nil, 8*time.Second)
	took := time.Since(start)
	if !errors.Is(err, runner.ErrTimeout) {
		t.Fatalf("hängendes Skript: %v\n%s", err, res.Stderr)
	}
	if took > 20*time.Second {
		t.Fatalf("Abbruch dauerte %s", took)
	}
	m := regexp.MustCompile(`child=(\d+)`).FindStringSubmatch(res.Stderr)
	if m == nil {
		t.Fatalf("Kindprozess nicht gestartet: %s", res.Stderr)
	}
	pid, _ := strconv.Atoi(m[1])
	if alive(pid) {
		t.Fatalf("Kindprozess %d läuft nach dem Zeitlimit weiter", pid)
	}
}

func alive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 2000)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

func TestOutputContract(t *testing.T) {
	r := newRunner(t, testScripts(t))
	res, err := r.Run(context.Background(), "noisy.ps1", nil, time.Minute)
	if err != nil {
		t.Fatalf("Ausgaben anderer Streams zerstören das JSON: %v\n%s", err, res.Stderr)
	}
	if string(res.Data) != `{"value":42}` {
		t.Errorf("Daten: %s", res.Data)
	}
	if !strings.Contains(res.Stderr, "warnung") || !strings.Contains(res.Stderr, "host") {
		t.Errorf("Hinweise fehlen in stderr: %q", res.Stderr)
	}

	_, err = r.Run(context.Background(), "fail.ps1", nil, time.Minute)
	var se *runner.ScriptError
	if !errors.As(err, &se) || se.Message != "absichtlich" || se.ExitCode != 1 {
		t.Errorf("Skriptfehler: %#v", err)
	}
	for _, s := range []string{"garbage.ps1", "twice.ps1"} {
		if _, err := r.Run(context.Background(), s, nil, time.Minute); !errors.As(err, &se) {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// Die Winget-Skripte echt ausführen, nur lesend: Inventar und ein Upgrade für
// ein Paket, das es nicht gibt. Braucht winget auf dem Rechner, deshalb nur
// mit WINFLEET_WINGET_TEST=1. Als angemeldeter Nutzer geht das Modul über den
// App Installer; der Beweis für SYSTEM kommt aus der VM-Probe (Test-M3.ps1).
func needWinget(t *testing.T) {
	t.Helper()
	if os.Getenv("WINFLEET_WINGET_TEST") != "1" {
		t.Skip("WINFLEET_WINGET_TEST=1 setzen, um winget lesend zu testen")
	}
}

func TestInventoryScriptReal(t *testing.T) {
	needWinget(t)
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.Inventory, map[string]any{}, 5*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	var out struct {
		Packages []struct {
			ID              string  `json:"id"`
			Name            string  `json:"name"`
			Source          string  `json:"source"`
			Installed       string  `json:"installed_version"`
			Available       *string `json:"available_version"`
			UpdateAvailable bool    `json:"update_available"`
			InstallerType   string  `json:"installer_type"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatal(err)
	}
	fromWinget, updates := 0, 0
	types := map[string]int{}
	for _, p := range out.Packages {
		types[p.InstallerType]++
		// App Installer ist auf jedem Windows 11 als MSIX installiert.
		if p.ID == "Microsoft.AppInstaller" && p.InstallerType != "msix" {
			t.Errorf("App Installer mit Typ %q, erwartet msix", p.InstallerType)
		}
		if p.ID == "" {
			t.Errorf("Paket ohne ID: %+v", p)
		}
		if p.Source == "winget" {
			fromWinget++
		}
		if p.UpdateAvailable {
			updates++
		}
	}
	t.Logf("%d Pakete, %d aus winget, %d Updates, Typen %v, %s", len(out.Packages), fromWinget, updates, types, res.Duration)
	if len(out.Packages) == 0 {
		t.Error("leeres Inventar")
	}
	// Die echte Ausgabe muss die Auswertung des Agents und die Prüfung des
	// Servers bestehen.
	inv, err := winget.ParseInventory(res.Data, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d Pakete übernommen, %d zum Upgrade", len(inv.Packages), len(winget.Upgradable(inv)))
}

func TestUpgradeScriptNotInstalledReal(t *testing.T) {
	needWinget(t)
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.Upgrade, map[string]any{"id": "WinFleet.Gibt.Es.Nicht", "attempt": 1}, 5*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	want := `{"matches":0,"before":null,"attempted":false,"install":null,"exception":null,"after_matches":0,"after":null}`
	if string(res.Data) != want {
		t.Errorf("Ausgabe %s", res.Data)
	}
}

func TestUpgradeScriptRejectsBadID(t *testing.T) {
	r := newRunner(t, ps.FS)
	for _, id := range []any{"a;b", "..", "x..y", 42, ""} {
		_, err := r.Run(context.Background(), ps.Upgrade, map[string]any{"id": id, "attempt": 1}, time.Minute)
		var se *runner.ScriptError
		if !errors.As(err, &se) || !strings.Contains(se.Message, "Paket-ID") {
			t.Errorf("ID %v: %v", id, err)
		}
	}
}

// Die Hilfsfunktionen, mit denen upgrade.ps1 den Zustand vor und nach dem
// Versuch liest, an einem echt installierten Paket prüfen. Nur lesend: Das
// Testskript ruft nie Update-WinGetPackage auf.
func TestInstalledPackageHelpersReal(t *testing.T) {
	needWinget(t)
	common, err := fs.ReadFile(ps.FS, "lib/Common.ps1")
	if err != nil {
		t.Fatal(err)
	}
	probe := `. (Join-Path $PSScriptRoot 'lib\Common.ps1')
Invoke-Main {
    param($Request)
    [void](Import-WinFleetModule $Request.module)
    $first = @(Get-WinGetPackage | Where-Object { $_.Source -eq 'winget' } | Select-Object -First 1)
    if ($first.Count -eq 0) { throw 'kein Paket aus winget installiert' }
    $id = Assert-WinFleetPackageId $first[0].Id
    $found = @(Get-WinFleetInstalled $id)
    $lower = @(Get-WinFleetInstalled $id.ToLowerInvariant())
    [ordered]@{ id = $id; matches = $found.Count; lower_matches = $lower.Count; package = (ConvertTo-WinFleetPackage $found[0]) }
}
`
	r := newRunner(t, fstest.MapFS{"lib/Common.ps1": {Data: common}, "probe.ps1": {Data: []byte(probe)}})
	res, err := r.Run(context.Background(), "probe.ps1", map[string]any{}, 5*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	t.Logf("%s", res.Data)
	var out struct {
		ID           string `json:"id"`
		Matches      int    `json:"matches"`
		LowerMatches int    `json:"lower_matches"`
		Package      struct {
			ID        string `json:"id"`
			Source    string `json:"source"`
			Installed string `json:"installed_version"`
		} `json:"package"`
	}
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatal(err)
	}
	if out.Matches != 1 || out.Package.ID != out.ID || out.Package.Source != "winget" || out.Package.Installed == "" {
		t.Errorf("Hilfsfunktionen liefern %+v", out)
	}
	if out.ID != strings.ToLower(out.ID) && out.LowerMatches != 0 {
		t.Errorf("Abgleich der ID beachtet Groß- und Kleinschreibung nicht: %+v", out)
	}
}

// M6: Windows-Update-Suche lesend mit dem echten Skript. Als angemeldeter
// Nutzer erlaubt die COM-API die Suche; Download und Installation prüft
// nur die VM-Probe als SYSTEM. Mit WINFLEET_WU_TEST=1.
func TestWUScanScriptReal(t *testing.T) {
	if os.Getenv("WINFLEET_WU_TEST") != "1" {
		t.Skip("WINFLEET_WU_TEST=1 setzen, um Windows Update lesend zu testen")
	}
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.WUScan, map[string]any{}, 20*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	var out struct {
		ResultCode    int   `json:"result_code"`
		HResult       int32 `json:"hresult"`
		RebootPending bool  `json:"reboot_pending"`
		Updates       []struct {
			UpdateID   string   `json:"update_id"`
			Title      string   `json:"title"`
			KBs        []string `json:"kbs"`
			Categories []struct {
				ID, Name, Type string
			} `json:"categories"`
		} `json:"updates"`
	}
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatalf("%v: %s", err, res.Data)
	}
	t.Logf("Ergebniscode %d, HRESULT 0x%08X, %d Updates, Neustart ausstehend %v, %s", out.ResultCode, uint32(out.HResult), len(out.Updates), out.RebootPending, res.Duration)
	for _, u := range out.Updates {
		if len(u.UpdateID) != 36 || len(u.Categories) == 0 {
			t.Errorf("Update unvollständig: %+v", u)
		}
		t.Logf("  %s %v %d Kategorien", u.Title, u.KBs, len(u.Categories))
	}
}

// M7: Suche und Versionsliste lesend mit den echten Skripten.
func TestSearchScriptReal(t *testing.T) {
	needWinget(t)
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.Search, map[string]any{"query": "7-Zip", "count": protocol.MaxSearchHits + 1}, 5*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	d, err := winget.ParseSearch("7-Zip", res.Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d Treffer, %s: %+v", len(d.Hits), res.Duration, d.Hits[:min(3, len(d.Hits))])
	found := false
	for _, h := range d.Hits {
		found = found || h.ID == "7zip.7zip"
	}
	if !found {
		t.Error("7zip.7zip nicht gefunden")
	}
}

func TestVersionsScriptReal(t *testing.T) {
	needWinget(t)
	r := newRunner(t, ps.FS)
	res, err := r.Run(context.Background(), ps.Versions, map[string]any{"id": "7zip.7zip"}, 5*time.Minute)
	if err != nil {
		t.Fatalf("%v\n%s", err, res.Stderr)
	}
	var out struct {
		Matches   int      `json:"matches"`
		Found     int      `json:"found"`
		Available []string `json:"available"`
	}
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatal(err)
	}
	t.Logf("installiert %d, Katalog %d, %d Versionen, neueste %v", out.Matches, out.Found, len(out.Available), out.Available[:min(3, len(out.Available))])
	if out.Found != 1 || len(out.Available) < 2 {
		t.Errorf("Ausgabe %s", res.Data)
	}
}

func TestSoftwareScriptsRejectBadInput(t *testing.T) {
	r := newRunner(t, ps.FS)
	for _, c := range []struct {
		script string
		params map[string]any
		want   string
	}{
		{ps.Install, map[string]any{"id": "a;b", "version": "", "attempt": 1}, "Paket-ID"},
		{ps.Install, map[string]any{"id": "Igor.Seven", "version": "1 & calc", "attempt": 1}, "Version"},
		{ps.Uninstall, map[string]any{"id": "x..y", "attempt": 1}, "Paket-ID"},
		{ps.Versions, map[string]any{"id": 42}, "Paket-ID"},
		{ps.Search, map[string]any{"query": "a;b", "count": 5}, "Suchbegriff"},
		{ps.Search, map[string]any{"query": "   ", "count": 5}, "Suchbegriff"},
		{ps.Search, map[string]any{"query": "ok", "count": 500}, "Trefferzahl"},
	} {
		_, err := r.Run(context.Background(), c.script, c.params, time.Minute)
		var se *runner.ScriptError
		if !errors.As(err, &se) || !strings.Contains(se.Message, c.want) {
			t.Errorf("%s %v: %v", c.script, c.params, err)
		}
	}
}

// E40: Ein fremdes Programm läuft im eigenen Job. Kinder zählen mit, Close
// beendet sie, und solange gehört der Runner ihm.
func TestStartProgram(t *testing.T) {
	r := newRunner(t, testScripts(t))
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	out := filepath.Join(r.TempDir, "kind.txt")
	p, err := r.StartProgram(cmdExe, `/c start /b ping.exe -n 60 127.0.0.1 >"`+out+`" & cd >"`+out+`.cwd" & exit 5`)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	end := time.Now().Add(20 * time.Second)
	for {
		code, done := p.Exited()
		if done {
			if code != 5 {
				t.Errorf("Code %d", code)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("Hauptprozess endet nicht")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if p.Empty() {
		t.Error("Kindprozess nicht gezählt")
	}
	if _, err := r.TryReserve(); !errors.Is(err, runner.ErrBusy) {
		t.Errorf("Runner frei, obwohl das Programm läuft: %v", err)
	}
	if b, err := os.ReadFile(out + ".cwd"); err != nil || !strings.Contains(strings.ToLower(string(b)), "system32") {
		t.Errorf("Arbeitsverzeichnis %q %v", b, err)
	}
	p.Close()
	x, err := r.TryReserve()
	if err != nil {
		t.Fatalf("Runner nach Close: %v", err)
	}
	x.Release()
	if _, err := r.StartProgram("setup.exe", ""); err == nil {
		t.Error("Pfad ohne Ordner angenommen")
	}
	if _, err := r.StartProgram(filepath.Join(r.TempDir, "fehlt.exe"), ""); err == nil {
		t.Error("fehlende Datei gestartet")
	}
	x, err = r.TryReserve()
	if err != nil {
		t.Fatalf("Runner nach Fehlern belegt: %v", err)
	}
	x.Release()
}
