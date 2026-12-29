//go:build windows

package defender

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

// fakeCIM spielt die Klassen von Defender nach. Die Ausnahmen stehen in der
// Datei WF_EXCL, eine je Zeile. WF_MODE: denied (nicht lesbar), refuse
// (ReturnValue), ignore (angenommen, nicht übernommen), none (ohne Defender,
// mit dem echten Fehler von Windows), down (antwortet nie), flaky (antwortet
// erst beim dritten Mal). Pausen entfallen.
const fakeCIM = `
$script:Asked = 0
function Start-Sleep { [CmdletBinding()] param($Seconds, $Milliseconds) }
function Get-CimInstance {
    [CmdletBinding()] param($Namespace, $ClassName)
    if ($Namespace -ne 'root/Microsoft/Windows/Defender') { throw "Namespace $Namespace" }
    if ($env:WF_MODE -eq 'none') { return CimCmdlets\Get-CimInstance -Namespace root/WinFleetGibtEsNicht -ClassName $ClassName -ErrorAction Stop }
    $script:Asked++
    if ($env:WF_MODE -eq 'down' -or ($env:WF_MODE -eq 'flaky' -and $script:Asked -lt 3)) { throw 'Der Remoteprozeduraufruf ist fehlgeschlagen.' }
    if ($ClassName -eq 'MSFT_MpComputerStatus') {
        return [pscustomobject]@{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true
            AntivirusSignatureVersion = '1.2.3.4'; AMProductVersion = '4.18'; AntivirusSignatureLastUpdated = $null }
    }
    if ($env:WF_MODE -eq 'denied') { return [pscustomobject]@{ ExclusionProcess = 'N/A: Must be an administrator to view exclusions' } }
    $l = @(Get-Content -LiteralPath $env:WF_EXCL -Encoding utf8 | Where-Object { $_ })
    return [pscustomobject]@{ ExclusionProcess = $(if ($l.Count) { [string[]]$l } else { $null }) }
}
function Invoke-CimMethod {
    [CmdletBinding()] param($Namespace, $ClassName, $MethodName, $Arguments)
    if ($ClassName -eq 'MSFT_MpSignature') { throw 'Der Remoteprozeduraufruf ist fehlgeschlagen.' }
    if ($ClassName -ne 'MSFT_MpPreference' -or $Arguments.Count -ne 1 -or $Arguments.ExclusionProcess -isnot [string[]]) { throw 'Aufruf falsch' }
    if ($env:WF_MODE -eq 'refuse') { return [pscustomobject]@{ ReturnValue = 5 } }
    if ($env:WF_MODE -ne 'ignore') {
        $p = $Arguments.ExclusionProcess[0]
        $l = @(Get-Content -LiteralPath $env:WF_EXCL -Encoding utf8 | Where-Object { $_ -and $_ -ne $p })
        if ($MethodName -eq 'Add') { $l += $p }
        Set-Content -LiteralPath $env:WF_EXCL -Value $l -Encoding utf8
    }
    return [pscustomobject]@{ ReturnValue = 0 }
}
`

// scriptRunner führt das echte defender.ps1 gegen fakeCIM aus.
type scriptRunner struct {
	t                *testing.T
	pwsh, excl, mode string
}

func (r scriptRunner) Run(ctx context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	dir := r.t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "ps", script))
	if err != nil {
		r.t.Fatal(err)
	}
	lib, err := os.ReadFile(filepath.Join("..", "ps", "lib", "Common.ps1"))
	if err != nil {
		r.t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, script), b, 0o600)
	os.Mkdir(filepath.Join(dir, "lib"), 0o700)
	os.WriteFile(filepath.Join(dir, "lib", "Common.ps1"), append(lib, fakeCIM...), 0o600)
	in, _ := json.Marshal(map[string]any{"module": "", "params": params})
	cmd := exec.CommandContext(ctx, r.pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(dir, script))
	cmd.Env = append(os.Environ(), "WF_EXCL="+r.excl, "WF_MODE="+r.mode)
	cmd.Stdin = bytes.NewReader(in)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, _ := cmd.Output()
	var res struct {
		OK    bool
		Data  json.RawMessage
		Error struct{ Message string }
	}
	if err := json.Unmarshal(out, &res); err != nil {
		r.t.Errorf("%v: %s\n%s", err, out, errb.Bytes())
		return runner.Result{}, err
	}
	if !res.OK {
		return runner.Result{}, errors.New(res.Error.Message)
	}
	return runner.Result{Data: res.Data}, nil
}

func TestExclusionScript(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("kein pwsh")
	}
	const exe = `C:\Program Files\WinFleet\winfleet-agent.exe`
	const other = `C:\Tools\anderes.exe`
	ctx := context.Background()
	setup := func(t *testing.T, mode string, list ...string) (Exclusions, func() string) {
		t.Parallel()
		excl := filepath.Join(t.TempDir(), "excl.txt")
		os.WriteFile(excl, []byte(strings.Join(list, "\r\n")+"\r\n"), 0o600)
		return Exclusions{Scripter: scriptRunner{t, pwsh, excl, mode}}, func() string {
			b, _ := os.ReadFile(excl)
			return strings.Join(strings.Fields(strings.ReplaceAll(string(b), "Program Files", "Program_Files")), "|")
		}
	}
	t.Run("setzen und entfernen", func(t *testing.T) {
		x, list := setup(t, "", other)
		if scanning, present, err := x.Check(ctx, exe); err != nil || !scanning || present {
			t.Fatalf("Check: %v %v %v", scanning, present, err)
		}
		if err := x.Add(ctx, exe); err != nil {
			t.Fatal(err)
		}
		if _, present, err := x.Check(ctx, strings.ToUpper(exe[:1])+exe[1:]); err != nil || !present {
			t.Fatalf("nach Add: %v %v", present, err)
		}
		if err := x.Remove(ctx, exe); err != nil {
			t.Fatal(err)
		}
		if got := list(); got != other {
			t.Fatalf("übrig: %s", got)
		}
	})
	t.Run("schon entfernt", func(t *testing.T) {
		x, _ := setup(t, "")
		if err := x.Remove(ctx, exe); err != nil {
			t.Fatal(err)
		}
	})
	for _, p := range []string{other, `winfleet-agent.exe`, `C:\*\winfleet-agent.exe`, `C:\a\..\%TEMP%\winfleet-agent.exe`, `\\srv\x\winfleet-agent.exe`} {
		t.Run("fremde Datei "+strings.ReplaceAll(p, `\`, "_"), func(t *testing.T) {
			x, list := setup(t, "", other)
			if err := x.Add(ctx, p); err == nil || !strings.Contains(err.Error(), "nur die Datei des Agents") {
				t.Fatalf("Add: %v", err)
			}
			if got := list(); got != other {
				t.Fatalf("Liste: %s", got)
			}
		})
	}
	t.Run("nicht lesbar", func(t *testing.T) {
		x, _ := setup(t, "denied")
		if _, _, err := x.Check(ctx, exe); err == nil {
			t.Fatal("ohne Fehler")
		}
	})
	t.Run("abgelehnt", func(t *testing.T) {
		x, _ := setup(t, "refuse")
		if err := x.Add(ctx, exe); err == nil || !strings.Contains(err.Error(), "ReturnValue 5") {
			t.Fatalf("Add: %v", err)
		}
	})
	t.Run("nicht übernommen", func(t *testing.T) {
		x, _ := setup(t, "ignore", exe)
		if err := x.Remove(ctx, exe); err == nil {
			t.Fatal("ohne Fehler")
		}
	})
	t.Run("antwortet nicht", func(t *testing.T) {
		x, _ := setup(t, "down")
		if _, _, err := x.Check(ctx, exe); !errors.Is(err, ErrUnreadable) {
			t.Fatalf("Check: %v", err)
		}
	})
	t.Run("ohne Defender", func(t *testing.T) {
		x, _ := setup(t, "none")
		if scanning, _, err := x.Check(ctx, exe); err != nil || scanning {
			t.Fatalf("Check: %v %v", scanning, err)
		}
		if err := x.Remove(ctx, exe); err == nil {
			t.Fatal("Entfernen ohne Defender gilt als erledigt")
		}
	})
}

// Nur ein fehlender Namespace heißt „kein Defender“; wer gerade neu startet,
// wird mehrmals gefragt.
func TestStatusScript(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("kein pwsh")
	}
	for _, tc := range []struct {
		mode, action string
		present      bool
		unreadable   bool
		failed       bool
	}{
		{"", "status", true, false, false},
		{"flaky", "status", true, false, false},
		{"down", "status", false, true, false},
		{"none", "status", false, false, false},
		{"flaky", "update", true, false, true},
		{"down", "update", false, true, true},
	} {
		t.Run(tc.action+" "+tc.mode, func(t *testing.T) {
			t.Parallel()
			e := New(scriptRunner{t, pwsh, os.DevNull, tc.mode}, filepath.Join(t.TempDir(), "defender.json"), quiet)
			st, err := e.run(context.Background(), tc.action)
			var ue *UpdateError
			if st.Present != tc.present || errors.Is(err, ErrUnreadable) != tc.unreadable || errors.As(err, &ue) != tc.failed {
				t.Fatalf("Stand %+v, Fehler %v", st, err)
			}
		})
	}
}
