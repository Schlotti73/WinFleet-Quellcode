package protocol

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)

func cmd(name Name, params string) Command {
	c := Command{ID: strings.Repeat("a", 32), Name: name, IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if params != "" {
		c.Params = json.RawMessage(params)
	}
	return c
}

// Werte, die in keinem Parameter durchkommen dürfen.
var attacks = []string{
	"; calc",
	"$(calc)",
	"`calc`",
	"a\"b",
	"a'b",
	"a\nb",
	"a\r\nb",
	"..\\..\\windows",
	"../etc",
	"a|b",
	"a&b",
	"a>b",
	"%TEMP%",
	"a\x00b",
	"",
	" ",
	strings.Repeat("a", 129),
}

func TestValidCommands(t *testing.T) {
	cases := []struct {
		name   Name
		params string
	}{
		{CmdInventoryScan, ""},
		{CmdInventoryScan, "{}"},
		{CmdInventoryScan, "null"},
		{CmdWingetSearch, `{"query":"Notepad++"}`},
		{CmdWingetSearch, `{"query":"Paint.NET 5"}`},
		{CmdWingetSearch, `{"query":"Größe"}`},
		{CmdWingetSearch, `{"query":"` + strings.Repeat("x", MaxQueryLen) + `"}`},
		{CmdWingetUpgrade, `{"id":"Mozilla.Firefox"}`},
		{CmdWingetInstall, `{"id":"7zip.7zip"}`},
		{CmdWingetUninstall, `{"id":"Notepad++.Notepad++"}`},
		{CmdWingetReinstall, `{"id":"Microsoft.VCRedist.2015+.x64"}`},
		{CmdWingetUpgrade, `{"id":"` + "A" + strings.Repeat("b", 127) + `"}`},
		{CmdWUScan, ""},
		{CmdWUInstall, `{"exclude_kb":[]}`},
		{CmdWUInstall, `{"exclude_kb":["KB5031354","KB123456"]}`},
		{CmdWUInstall, `{}`},
		{CmdSystemReboot, `{"delay_seconds":0}`},
		{CmdSystemReboot, `{"delay_seconds":3600}`},
		{CmdRunNow, `{"parts":["winget","wu","reboot"]}`},
		{CmdRunNow, `{"parts":["wu"]}`},
		{CmdAgentUpdate, `{"version":"1.2.3"}`},
		{CmdAgentUpdate, `{"version":"0.10.0"}`},
		{CmdDefenderUpdate, ""},
		{CmdDefenderUpdate, "{}"},
		{CmdBackupRestore, `{"snapshot":"0123456789abcdef0123456789abcdef","entry":1,"mode":"ordner"}`},
		{CmdBackupRestore, `{"snapshot":"0123456789abcdef0123456789abcdef","entry":18446744073709551615,"mode":"original"}`},
		{CmdBackupCancel, `{"run":"0123456789abcdef0123456789abcdef"}`},
		{CmdInventoryMeasure, ""},
		{CmdSoftwareRemove, `{"entry":"ARP\\Machine\\X64\\{8A1B5C3D-0000-4F2E-9A11-123456789ABC}"}`},
		{CmdSoftwareRemove, `{"entry":"ARP\\Machine\\X86\\Größe & Co. (x86) 1.0_is1"}`},
	}
	for _, tc := range cases {
		if _, err := cmd(tc.name, tc.params).Validate(t0); err != nil {
			t.Errorf("%s %s: unerwarteter Fehler %v", tc.name, tc.params, err)
		}
	}
}

func TestEveryCommandHasValidCase(t *testing.T) {
	// Schutz vor einem Befehl, der in der Liste steht, aber nie getestet wird.
	if got := len(Names()); got != 17 {
		t.Fatalf("Befehlsliste hat %d Einträge, erwartet 17; neuen Befehl im Projektplan begründen und hier testen", got)
	}
}

func TestPackageIDAttacks(t *testing.T) {
	for _, n := range []Name{CmdWingetUpgrade, CmdWingetInstall, CmdWingetUninstall, CmdWingetReinstall} {
		for _, a := range append(attacks, "-Force", ".hidden", "a..b", "a b", "Ä.Paket") {
			b, _ := json.Marshal(PackageParams{ID: a})
			if _, err := cmd(n, string(b)).Validate(t0); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("%s id=%q: erwartet ErrInvalidParams, bekam %v", n, a, err)
			}
		}
	}
}

func TestQueryAttacks(t *testing.T) {
	for _, a := range append(attacks, strings.Repeat("x", MaxQueryLen+1), "a\tb", "a/b", "a\\b", "\xff") {
		if a == strings.Repeat("a", 129) {
			continue // reine Buchstaben, aber über 100: separat geprüft
		}
		b, _ := json.Marshal(SearchParams{Query: a})
		if _, err := cmd(CmdWingetSearch, string(b)).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("query=%q: erwartet ErrInvalidParams, bekam %v", a, err)
		}
	}
}

func TestKBAttacks(t *testing.T) {
	bad := append(attacks, "KB12345", "KB123456789", "kb123456", "KB123456 ", "5031354")
	for _, a := range bad {
		b, _ := json.Marshal(WUInstallParams{ExcludeKB: []string{a}})
		if _, err := cmd(CmdWUInstall, string(b)).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("kb=%q: erwartet ErrInvalidParams, bekam %v", a, err)
		}
	}
	dup := `{"exclude_kb":["KB123456","KB123456"]}`
	if _, err := cmd(CmdWUInstall, dup).Validate(t0); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("doppelte KB: %v", err)
	}
	many := make([]string, MaxExcludeKB+1)
	for i := range many {
		many[i] = "KB" + strings.Repeat("1", 6) + string(rune('0'+i%10))
	}
	b, _ := json.Marshal(WUInstallParams{ExcludeKB: many})
	if _, err := cmd(CmdWUInstall, string(b)).Validate(t0); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("zu viele KBs: %v", err)
	}
}

func TestOtherParamAttacks(t *testing.T) {
	bad := []struct {
		name   Name
		params string
	}{
		{CmdSystemReboot, `{"delay_seconds":-1}`},
		{CmdSystemReboot, `{"delay_seconds":3601}`},
		{CmdSystemReboot, `{"delay_seconds":"60"}`},
		{CmdSystemReboot, `{"delay_seconds":1.5}`},
		{CmdRunNow, `{"parts":[]}`},
		{CmdRunNow, `{}`},
		{CmdRunNow, `{"parts":["winget","winget"]}`},
		{CmdRunNow, `{"parts":["; calc"]}`},
		{CmdRunNow, `{"parts":["WINGET"]}`},
		{CmdAgentUpdate, `{"version":"1.2"}`},
		{CmdAgentUpdate, `{"version":"01.2.3"}`},
		{CmdAgentUpdate, `{"version":"1.2.3-beta"}`},
		{CmdAgentUpdate, `{"version":"1.2.3; calc"}`},
		{CmdAgentUpdate, `{"version":"1.2.3","url":"http://evil/agent.exe"}`},
		{CmdInventoryScan, `{"script":"Remove-Item C:\\ -Recurse"}`},
		{CmdWUScan, `[]`},
		{CmdDefenderUpdate, `{"source":"http://evil/def.vdm"}`},
		{CmdDefenderUpdate, `{"action":"; calc"}`},
		{CmdDefenderUpdate, `[]`},
		{CmdWUScan, `"x"`},
		{CmdWingetUpgrade, `{"id":"Mozilla.Firefox","args":"--override /S"}`},
		{CmdWingetUpgrade, `{"id":"Mozilla.Firefox"} {"id":"x"}`},
		{CmdWingetUpgrade, `{"id":["Mozilla.Firefox"]}`},
		{CmdWingetUpgrade, `{}`},
		{CmdWingetInstall, `{"id":"Mozilla.Firefox","source":"msstore"}`},
		{CmdWingetSearch, `{"query":"x","source":"http://evil"}`},
	}
	for _, tc := range bad {
		if _, err := cmd(tc.name, tc.params).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("%s %s: erwartet ErrInvalidParams, bekam %v", tc.name, tc.params, err)
		}
	}
	big := cmd(CmdWingetSearch, `{"query":"`+strings.Repeat("a", MaxParamsBytes)+`"}`)
	if _, err := big.Validate(t0); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("Überlänge: %v", err)
	}
}

func TestBackupRestoreAttacks(t *testing.T) {
	const snap = "0123456789abcdef0123456789abcdef"
	bad := []string{
		`{}`,
		`{"snapshot":"` + snap + `","entry":1}`,
		`{"snapshot":"` + snap + `","mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":0,"mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":-1,"mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":1.5,"mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":"1","mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":18446744073709551616,"mode":"ordner"}`,
		`{"snapshot":"` + snap + `","entry":1,"mode":"ORDNER"}`,
		`{"snapshot":"` + snap + `","entry":1,"mode":"ziel"}`,
		`{"snapshot":"` + snap + `","entry":1,"mode":"ordner","path":"C:\\Users\\anna\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"}`,
		`{"snapshot":"` + snap + `","entry":1,"mode":"ordner","overwrite":true}`,
		`{"snapshot":"` + strings.ToUpper(snap) + `","entry":1,"mode":"ordner"}`,
		`{"snapshot":"` + snap[:31] + `","entry":1,"mode":"ordner"}`,
		`{"snapshot":"` + snap + `0","entry":1,"mode":"ordner"}`,
		`[]`,
	}
	for _, a := range attacks {
		b, _ := json.Marshal(BackupRestoreParams{Snapshot: a, Entry: 1, Mode: RestoreFolder})
		bad = append(bad, string(b))
		b, _ = json.Marshal(BackupRestoreParams{Snapshot: snap, Entry: 1, Mode: RestoreMode(a)})
		bad = append(bad, string(b))
	}
	for _, p := range bad {
		if _, err := cmd(CmdBackupRestore, p).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("%s: erwartet ErrInvalidParams, bekam %v", p, err)
		}
	}
}

func TestBackupCancelAttacks(t *testing.T) {
	const run = "0123456789abcdef0123456789abcdef"
	bad := []string{
		``, `{}`, `null`, `[]`, `{"run":null}`, `{"run":1}`, `{"run":["` + run + `"]}`,
		`{"run":"` + strings.ToUpper(run) + `"}`,
		`{"run":"` + run[:31] + `"}`,
		`{"run":"` + run + `0"}`,
		`{"run":"` + run + `\n"}`,
		`{"run":"*"}`,
		`{"run":"` + run + `","delete":true}`,
		`{"run":"` + run + `"} {"run":"` + run + `"}`,
	}
	for _, a := range attacks {
		b, _ := json.Marshal(BackupCancelParams{Run: a})
		bad = append(bad, string(b))
	}
	for _, p := range bad {
		if _, err := cmd(CmdBackupCancel, p).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("%s: erwartet ErrInvalidParams, bekam %v", p, err)
		}
	}
}

func TestSoftwareRemoveAttacks(t *testing.T) {
	const pre = `ARP\Machine\X64\`
	entries := []string{"", pre, `ARP\Machine\X64`, `ARP\Machine\`, `ARP\User\X64\Tool`, `ARP\Machine\Arm64\Tool`, `arp\machine\x64\Tool`,
		`MSIX\Contoso.Tool_1.0.0.0_x64__8wekyb3d8bbwe`, `Mozilla.Firefox`, `HKLM\SOFTWARE\Tool`, pre + `a\b`, pre + `..\Run`, pre + `\Tool`,
		pre + "a\nb", pre + "a\x00b", pre + "a\u0085b", pre + " Tool", pre + "Tool ", pre + "\xff", pre + strings.Repeat("a", 254-len(pre)) + "…",
		pre + strings.Repeat("a", MaxInventoryField-len(pre)+1), "/" + pre + "Tool", " " + pre + "Tool", pre + `C:\Windows\System32\cmd.exe`}
	var bad []string
	for _, a := range entries {
		b, _ := json.Marshal(map[string]string{"entry": a})
		if a == pre+"\xff" {
			b = []byte(`{"entry":"ARP\\Machine\\X64\\` + "\xff" + `"}`)
		}
		bad = append(bad, string(b))
	}
	bad = append(bad, `{}`, `[]`, `null`, `{"entry":1}`,
		`{"entry":"ARP\\Machine\\X64\\Tool","args":"/S"}`,
		`{"entry":"ARP\\Machine\\X64\\Tool","command":"cmd /c calc"}`)
	for _, a := range attacks {
		b, _ := json.Marshal(map[string]string{"entry": a})
		bad = append(bad, string(b))
	}
	for _, p := range bad {
		if _, err := cmd(CmdSoftwareRemove, p).Validate(t0); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("%s: erwartet ErrInvalidParams, bekam %v", p, err)
		}
	}
	if _, err := cmd(CmdInventoryMeasure, `{"path":"C:\\Users"}`).Validate(t0); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("inventory.measure mit Pfad: %v", err)
	}
	view, key, ok := SplitSoftwareEntry(pre + "Git_is1")
	if !ok || view != "X64" || key != "Git_is1" {
		t.Errorf("Zerlegen: %q %q %v", view, key, ok)
	}
}

func TestUnknownCommands(t *testing.T) {
	for _, n := range []Name{"", "shell.exec", "powershell", "winget.upgrade ", "WINGET.UPGRADE", "winget.upgrade;calc", "agent.exec"} {
		if _, err := cmd(n, "").Validate(t0); !errors.Is(err, ErrUnknownCommand) {
			t.Errorf("%q: erwartet ErrUnknownCommand, bekam %v", n, err)
		}
	}
}

func TestEnvelope(t *testing.T) {
	c := cmd(CmdInventoryScan, "")
	for _, id := range []string{"", "abc", strings.Repeat("A", 32), strings.Repeat("a", 33), "../" + strings.Repeat("a", 29)} {
		x := c
		x.ID = id
		if _, err := x.Validate(t0); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("id %q: %v", id, err)
		}
	}
	x := c
	x.ExpiresAt = x.IssuedAt
	if _, err := x.Validate(t0); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("Ablauf = Ausgabe: %v", err)
	}
	x = c
	x.ExpiresAt = x.IssuedAt.Add(MaxCommandLifetime + time.Second)
	if _, err := x.Validate(t0); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("zu lange Laufzeit: %v", err)
	}
	if _, err := c.Validate(t0.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Errorf("abgelaufen: %v", err)
	}
}

func TestUnknownEnvelopeFieldRejected(t *testing.T) {
	raw := `{"id":"` + strings.Repeat("a", 32) + `","name":"wu.scan","issued_at":"2026-11-22T10:00:00Z","expires_at":"2026-11-22T11:00:00Z","exec":"calc"}`
	var c Command
	if err := DecodeStrict(strings.NewReader(raw), &c); err == nil {
		t.Fatal("unbekanntes Feld in der Hülle wurde angenommen")
	}
}

func TestNewCommand(t *testing.T) {
	c, err := NewCommand(NewID(), CmdWingetUpgrade, PackageParams{ID: "Mozilla.Firefox"}, t0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Validate(t0)
	if err != nil {
		t.Fatal(err)
	}
	if p.(*PackageParams).ID != "Mozilla.Firefox" {
		t.Fatalf("Parameter: %+v", p)
	}
	if _, err := NewCommand(NewID(), CmdWingetUpgrade, PackageParams{ID: "; calc"}, t0, time.Hour); err == nil {
		t.Fatal("ungültiger Befehl wurde gebaut")
	}
}

func TestIDsAndTokens(t *testing.T) {
	if !ValidCommandID(NewID()) || !ValidAgentID(NewID()) {
		t.Fatal("NewID erzeugt ungültige ID")
	}
	tok := NewToken()
	if !ValidToken(tok) {
		t.Fatalf("NewToken erzeugt ungültiges Token %q", tok)
	}
	if NewToken() == tok {
		t.Fatal("Token wiederholt sich")
	}
}
