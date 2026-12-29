package arp

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

const pre = `ARP\Machine\X64\`

type fakeReg struct{ m map[string]Entry }

func (r *fakeReg) Get(id string) (Entry, bool, error) { e, ok := r.m[id]; return e, ok, nil }
func (r *fakeReg) List() (out []Entry, err error) {
	for _, e := range r.m {
		out = append(out, e)
	}
	return out, nil
}
func (r *fakeReg) add(e Entry) string {
	if e.ID == "" {
		e.ID = pre + e.Key
	}
	r.m[e.ID] = e
	return e.ID
}

type fakeProc struct {
	polls    int
	exitAt   int // Abfrage, ab der der Hauptprozess beendet ist
	emptyAt  int
	code     uint32
	onPoll   func(n int)
	closed   int
	neverEnd bool
}

func (p *fakeProc) Exited() (uint32, bool) {
	p.polls++
	if p.onPoll != nil {
		p.onPoll(p.polls)
	}
	return p.code, !p.neverEnd && p.polls >= p.exitAt
}
func (p *fakeProc) Empty() bool { return p.polls >= p.emptyAt }
func (p *fakeProc) Close()      { p.closed++ }

func newSoft(t *testing.T) (*Software, *fakeReg) {
	r := &fakeReg{m: map[string]Entry{}}
	return &Software{Reg: r, Path: filepath.Join(t.TempDir(), "sizes.json"), Own: OwnProduct,
		Safe:   func(Entry, []string) error { return nil },
		Folder: func(p string) (string, bool) { return p, p != "" && !strings.Contains(p, "gesperrt") },
		Size:   func(string, func() bool) (int64, error) { return 1000, nil },
		Poll:   time.Millisecond, Settle: 20 * time.Millisecond, RemoveLimit: 5 * time.Second}, r
}

const guid = "{8A1B5C3D-0000-4F2E-9A11-123456789ABC}"

func TestPlan(t *testing.T) {
	s, _ := newSoft(t)
	quiet := `"C:\Program Files\Tool\unins000.exe" /VERYSILENT`
	for name, c := range map[string]struct {
		e      Entry
		unsafe bool
		want   string
		args   string
	}{
		"MSI":                       {Entry{Key: guid, MSI: true, QuietUninstall: quiet}, false, protocol.RemovalOK, "/x " + guid + " /qn /norestart"},
		"still":                     {Entry{Key: "Tool", QuietUninstall: quiet}, false, protocol.RemovalOK, "/VERYSILENT"},
		"MSI ohne Produktcode":      {Entry{Key: "Tool", MSI: true}, false, protocol.RemovalNoQuiet, ""},
		"Produktcode mit Schaltern": {Entry{Key: guid + " /i x", MSI: true}, false, protocol.RemovalNoQuiet, ""},
		"nur normaler Deinstaller":  {Entry{Key: "Tool", Uninstall: `"C:\Program Files\Tool\unins000.exe"`}, false, protocol.RemovalNoQuiet, ""},
		"NoRemove":                  {Entry{Key: guid, MSI: true, NoRemove: true}, false, protocol.RemovalNoRemove, ""},
		"SystemComponent":           {Entry{Key: guid, MSI: true, SystemComponent: true}, false, protocol.RemovalSystem, ""},
		"Agent":                     {Entry{Key: guid, MSI: true, Name: "WinFleet Agent"}, false, protocol.RemovalAgent, ""},
		"Hersteller WinFleet":       {Entry{Key: guid, MSI: true, Name: "x", Publisher: "winfleet"}, false, protocol.RemovalAgent, ""},
		"änderbar":                  {Entry{Key: "Tool", QuietUninstall: quiet}, true, protocol.RemovalUnsafe, ""},
		"MSI, Eintrag änderbar":     {Entry{Key: guid, MSI: true}, true, protocol.RemovalUnsafe, ""},
		"MsiExec im Befehl":         {Entry{Key: "Tool", QuietUninstall: "MsiExec.exe /X" + guid + " /qn"}, false, protocol.RemovalNoQuiet, ""},
	} {
		s.Safe = func(Entry, []string) error {
			if c.unsafe {
				return errors.New("änderbar")
			}
			return nil
		}
		cmd, reason, _ := s.plan(c.e)
		if reason != c.want || cmd.Args != c.args || (reason != protocol.RemovalOK) != (cmd.Exe == "") {
			t.Errorf("%s: %q %+v", name, reason, cmd)
		}
	}
}

func TestParseCommand(t *testing.T) {
	ok := map[string][]string{
		`"C:\Program Files\Tool\unins000.exe" /SILENT`:                                     {`C:\Program Files\Tool\unins000.exe`, "/SILENT"},
		`C:\Program Files\Tool\uninst.exe /S`:                                              {`C:\Program Files\Tool\uninst.exe`, "/S"},
		`C:\Program Files\Tool.exe.d\UNINST.EXE`:                                           {`C:\Program Files\Tool.exe.d\UNINST.EXE`, ""},
		`"C:\ProgramData\Package Cache\` + guid + `\setup.exe" /uninstall /quiet`:          {`C:\ProgramData\Package Cache\` + guid + `\setup.exe`, "/uninstall /quiet"},
		`"C:\Program Files\T\u.exe" --log "C:\Program Files\T\log" _?=C:\Program Files\T\`: {`C:\Program Files\T\u.exe`, `--log "C:\Program Files\T\log" _?=C:\Program Files\T\`},
	}
	for raw, want := range ok {
		c, paths, err := parseCommand(raw)
		if err != nil || c.Exe != want[0] || c.Args != want[1] || paths[0] != want[0] {
			t.Errorf("%s: %+v %v %v", raw, c, paths, err)
		}
	}
	if _, paths, _ := parseCommand(`"C:\Program Files\T\u.exe" --log "C:\ProgramData\T\log" _?=C:\Program Files\T\`); len(paths) != 3 ||
		paths[1] != `C:\ProgramData\T\log` || paths[2] != `C:\Program Files\T` {
		t.Errorf("Pfade in Argumenten: %q", paths)
	}
	for _, raw := range []string{"", " ", `"`, `"C:\Program Files\Tool\u.exe`, `uninstall.exe /S`, `.\u.exe`, `C:u.exe`, `\\server\x\u.exe /S`,
		`"\\?\C:\Program Files\u.exe"`, `C:\Program Files\Tool\uninst.bat /S`, `C:\Program Files\Tool\uninst.cmd`,
		`cmd.exe /c del C:\x`, `"C:\Windows\System32\cmd.exe" /c calc`, `C:\WINDOWS\system32\rundll32.exe C:\Program Files\T\x.dll,Un`,
		`C:\Windows\uninst.exe /S`, `"C:\Program Files\PowerShell\7\pwsh.exe" -c calc`, `"C:\Program Files\Python\python.exe" x.py`,
		`"C:\Program Files\..\Windows\System32\cmd.exe" /c calc`, `"C:\Program Files\.\u.exe"`, `"C:/Program Files/T/u.exe"`,
		`"C:\Program Files\T\u.exe:x.exe"`, `"C:\Program Files\T\u.exe " /S`, `"%TEMP%\u.exe" /S`, `"C:\%x%\u.exe" /S`,
		"\"C:\\Program Files\\T\\u.exe\" /S\r\ncalc", `"C:\Program Files\T\u.exe" -f1\\server\x.iss`, `"C:\Program Files\T\u.exe" -f1C:\..\x.iss`,
		`"C:\Program Files\T\u.exe" /l C:\a b /S`, `"C:\Program Files\T\u.exe" ` + strings.Repeat("x", 5000)} {
		if c, _, err := parseCommand(raw); err == nil {
			t.Errorf("%q angenommen: %+v", raw, c)
		}
	}
}

func TestRemove(t *testing.T) {
	tool := Entry{Key: "Tool", Name: "Tool\n1", Version: "1.0", QuietUninstall: `"C:\Program Files\Tool\u.exe" /S`}
	run := func(t *testing.T, e Entry, p *fakeProc, f func(s *Software, r *fakeReg)) (protocol.SoftwareRemoveData, error, int) {
		s, r := newSoft(t)
		id := r.add(e)
		starts := 0
		s.Start = func(c Command) (Process, error) { starts++; return p, nil }
		if f != nil {
			f(s, r)
		}
		d, err := s.Remove(context.Background(), id)
		if starts > 1 {
			t.Errorf("%d Versuche", starts)
		}
		if starts == 1 && p.closed != 1 {
			t.Error("Prozessbaum nicht beendet")
		}
		return d, err, starts
	}
	id := pre + "Tool"
	t.Run("Kopie räumt nach dem Hauptprozess auf", func(t *testing.T) {
		p := &fakeProc{exitAt: 1, emptyAt: 8}
		d, err, _ := run(t, tool, p, func(_ *Software, r *fakeReg) {
			p.onPoll = func(n int) {
				if n == 5 {
					delete(r.m, id)
				}
			}
		})
		if err != nil || !d.Removed || d.Name != "Tool 1" || d.Version != "1.0" || p.polls < 8 {
			t.Fatalf("%+v %v, %d Abfragen", d, err, p.polls)
		}
	})
	t.Run("Eintrag bleibt", func(t *testing.T) {
		d, err, _ := run(t, tool, &fakeProc{exitAt: 1, emptyAt: 1, code: 5}, nil)
		if err != nil || d.Removed || d.ExitCode != 5 {
			t.Fatalf("%+v %v", d, err)
		}
	})
	t.Run("Neustart nötig", func(t *testing.T) {
		d, err, _ := run(t, Entry{Key: guid, MSI: true}, &fakeProc{exitAt: 2, emptyAt: 2, code: 3010}, func(s *Software, r *fakeReg) {
			start := s.Start
			s.Start = func(c Command) (Process, error) {
				if c.Exe != "msiexec.exe" || c.Args != "/x "+guid+" /qn /norestart" {
					t.Errorf("Befehl %+v", c)
				}
				delete(r.m, pre+guid)
				return start(c)
			}
		})
		if err != nil || !d.Removed || !d.RebootRequired {
			t.Fatalf("%+v %v", d, err)
		}
	})
	t.Run("hängt mit offenem Fenster", func(t *testing.T) {
		d, err, _ := run(t, tool, &fakeProc{neverEnd: true}, func(s *Software, _ *fakeReg) { s.RemoveLimit = 30 * time.Millisecond })
		if !errors.Is(err, ErrTimeout) || d.Removed {
			t.Fatalf("%+v %v", d, err)
		}
	})
	t.Run("entfernt, aber Fenster bleibt offen", func(t *testing.T) {
		p := &fakeProc{neverEnd: true}
		d, err, _ := run(t, tool, p, func(_ *Software, r *fakeReg) { p.onPoll = func(int) { delete(r.m, id) } })
		if err != nil || !d.Removed {
			t.Fatalf("%+v %v", d, err)
		}
	})
	t.Run("gesperrt", func(t *testing.T) {
		e := tool
		e.Name = "WinFleet Agent"
		d, err, starts := run(t, e, nil, nil)
		var nr *ErrNotRemovable
		if !errors.As(err, &nr) || nr.Reason != protocol.RemovalAgent || d.Reason != protocol.RemovalAgent || starts != 0 {
			t.Fatalf("%+v %v, %d Starts", d, err, starts)
		}
	})
	t.Run("schon weg", func(t *testing.T) {
		d, err, starts := run(t, tool, nil, func(_ *Software, r *fakeReg) { delete(r.m, id) })
		if err != nil || !d.Removed || starts != 0 {
			t.Fatalf("%+v %v", d, err)
		}
	})
}

func TestMeasureAndAnnotate(t *testing.T) {
	s, r := newSoft(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	known := r.add(Entry{Key: "Known", Version: "1", Size: 5 << 20, InstallLocation: `C:\Program Files\Known`})
	own := r.add(Entry{Key: "Own", Version: "1", InstallLocation: `C:\Program Files\Own`})
	none := r.add(Entry{Key: "None", Version: "1"})
	locked := r.add(Entry{Key: "Locked", Version: "1", InstallLocation: `C:\gesperrt`})
	outer := r.add(Entry{Key: "Outer", Version: "1", InstallLocation: `C:\Program Files\Suite`})
	inner := r.add(Entry{Key: "Inner", Version: "1", InstallLocation: `C:\Program Files\SUITE\App`})
	var measuredDirs []string
	s.Size = func(dir string, _ func() bool) (int64, error) {
		measuredDirs = append(measuredDirs, dir)
		return 1234, nil
	}
	ids := []string{known, own, own, none, locked, outer, inner, "", `MSIX\x`, pre + "Weg"}
	d, err := s.Measure(context.Background(), ids)
	if err != nil || d != (protocol.MeasureData{Measured: 1, NoFolder: 1, Skipped: 3}) || len(measuredDirs) != 1 || measuredDirs[0] != `C:\Program Files\Own` {
		t.Fatalf("%+v %v %q", d, err, measuredDirs)
	}
	annotate := func(s *Software, p protocol.InventoryPackage, id string) protocol.InventoryPackage {
		s.Annotate(&p, id)
		inv := protocol.Inventory{CollectedAt: now, Packages: []protocol.InventoryPackage{p}}
		if err := inv.Validate(); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return p
	}
	// Der Wert überlebt einen Neustart und gilt bis zum Versionswechsel.
	again := &Software{Reg: r, Path: s.Path, Own: s.Own, Safe: s.Safe, Folder: s.Folder, Size: s.Size, Now: s.Now}
	p := annotate(again, protocol.InventoryPackage{ID: "Contoso.Own", Source: "winget"}, own)
	if p.Size != 1234 || p.SizeFrom != protocol.SizeMeasured || !p.MeasuredAt.Equal(now) || p.Removal != "" {
		t.Fatalf("gemessen: %+v", p)
	}
	if d, _ := again.Measure(context.Background(), []string{own}); d.Measured != 0 || len(measuredDirs) != 1 {
		t.Errorf("Gemessenes erneut gemessen: %+v", d)
	}
	e := r.m[own]
	e.Version = "2"
	r.m[own] = e
	if p := annotate(again, protocol.InventoryPackage{ID: "Contoso.Own", Source: "winget"}, own); p.Size != 0 || p.SizeFrom != "" {
		t.Errorf("Messung gilt nach dem Versionswechsel weiter: %+v", p)
	}
	if p := annotate(again, protocol.InventoryPackage{ID: known}, known); p.Size != 5<<20 || p.SizeFrom != protocol.SizeInstaller || p.Removal != protocol.RemovalNoQuiet {
		t.Errorf("laut Installer: %+v", p)
	}
	for id, want := range map[string]string{
		`MSIX\Contoso_1.0_x64__abc`: protocol.RemovalMSIX, `ARP\User\X64\Tool`: protocol.RemovalUser, `ARP\Machine\Arm64\Tool`: protocol.RemovalBadID, "Seltsam": "", pre + "Weg": "",
	} {
		if p := annotate(again, protocol.InventoryPackage{ID: id}, id); p.Removal != want || p.Size != 0 {
			t.Errorf("%s: %+v", id, p)
		}
	}
	// Gekürzte Kennung im Inventar.
	long := r.add(Entry{Key: strings.Repeat("k", 230), QuietUninstall: `"C:\Program Files\Tool\u.exe" /S`})
	if p := annotate(again, protocol.InventoryPackage{ID: long[:200] + "…"}, long); p.Removal != protocol.RemovalBadID {
		t.Errorf("gekürzt: %+v", p)
	}
	if p := annotate(again, protocol.InventoryPackage{ID: long}, long); p.Removal != protocol.RemovalOK {
		t.Errorf("lang, aber ganz: %+v", p)
	}
}

func TestMeasureLimit(t *testing.T) {
	s, r := newSoft(t)
	a := r.add(Entry{Key: "A", InstallLocation: `C:\Program Files\A`})
	b := r.add(Entry{Key: "B", InstallLocation: `C:\Program Files\B`})
	s.MeasureLimit = 50 * time.Millisecond
	n := 0
	s.Size = func(_ string, stop func() bool) (int64, error) {
		if n++; n == 2 {
			for !stop() {
				time.Sleep(time.Millisecond)
			}
			return 0, errStopped
		}
		return 7, nil
	}
	d, err := s.Measure(context.Background(), []string{a, b})
	if err != nil || d.Measured != 1 || !d.TimedOut || d.Skipped != 0 {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestFolderSize(t *testing.T) {
	base := t.TempDir()
	app, other := filepath.Join(base, "app"), filepath.Join(base, "other")
	for p, n := range map[string]int{"app/a.bin": 100, "app/x/y/b.bin": 23, "other/big.bin": 5000} {
		p = filepath.Join(base, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(app, "link"), other).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if n, err := FolderSize(app, nil); err != nil || n != 123 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := FolderSize(app, func() bool { return true }); !errors.Is(err, errStopped) {
		t.Errorf("angehalten: %v", err)
	}
	if dir, ok := Folder(`"` + app + `\"`); !ok || !strings.EqualFold(dir, longPath(app)) {
		t.Errorf("Ordner abgelehnt: %q", dir)
	}
	win := os.Getenv("SystemRoot")
	home, _ := os.UserHomeDir()
	for _, p := range []string{"", `C:\`, "C:", `C:\Windows`, win + `\System32`, `C:\Program Files`, `C:\PROGRA~1`, `C:\Program Files\`, `C:\Program Files (x86)`,
		`C:\Program Files\Common Files`, `C:\ProgramData`, `C:\Users`, home, home + `\AppData\Local`, `\\localhost\c$\Program Files`, `Program Files\x`,
		`C:\Program Files\..`, filepath.Join(app, "link"), filepath.Join(app, "link", "tiefer"), filepath.Join(app, "a.bin"), filepath.Join(app, "fehlt")} {
		if dir, ok := Folder(p); ok {
			t.Errorf("Ordner %q angenommen als %q", p, dir)
		}
	}
}

// Ein Deinstaller in einem Ordner, den ein normaler Nutzer ändern kann, gilt
// als unsicher; Dateien von Windows sind sicher.
func TestGuardPath(t *testing.T) {
	g := SystemGuard()
	sys, _ := windows.GetSystemDirectory()
	if err := g.Path(filepath.Join(sys, "msiexec.exe")); err != nil {
		t.Errorf("msiexec: %v", err)
	}
	f := filepath.Join(t.TempDir(), "u.exe")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := g.Path(f); err == nil {
		t.Error("Datei eines Nutzers gilt als sicher")
	}
	// Datei und Ordner nur für Administratoren, aber darüber darf jeder den
	// Ordner austauschen.
	tok, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := Guard{Trusted: append(g.Trusted, tok.User.Sid)}
	dir := filepath.Dir(f)
	if err := me.Path(f); err != nil {
		t.Fatalf("mit eigenem Konto als vertrauenswürdig: %v", err)
	}
	setACL := func(path, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	user := tok.User.Sid.String()
	full := "D:P(A;OICI;FA;;;" + user + ")"
	for name, c := range map[string]struct {
		path, sddl string
		ok         bool
	}{
		"Datei lesbar für alle":               {f, full + "(A;;FRFX;;;WD)", true},
		"Datei schreibbar für Nutzer":         {f, full + "(A;;0x2;;;BU)", false},
		"Datei, Rechte änderbar":              {f, full + "(A;;WD;;;BU)", false},
		"Datei mit Bedingung":                 {f, full + "(XA;;FR;;;WD;(Member_of {SID(BA)}))", false},
		"Ordner, Dateien anlegen":             {dir, full + "(A;;0x2;;;BU)", false},
		"Ordner, Unterordner anlegen":         {dir, full + "(A;;0x4;;;AU)", false},
		"Ordner, Kinder löschen":              {dir, full + "(A;;0x40;;;BU)", false},
		"Ordner, nur für Kinder":              {dir, full + "(A;OICIIO;FA;;;CO)", true},
		"Ordner darüber, Unterordner anlegen": {filepath.Dir(dir), full + "(A;;0x4;;;BU)", true},
		"Ordner darüber, Kinder löschen":      {filepath.Dir(dir), full + "(A;;0x40;;;BU)", false},
		"Ordner darüber löschen":              {filepath.Dir(dir), full + "(A;;SD;;;BU)", false},
	} {
		setACL(c.path, c.sddl)
		if err := me.Path(f); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		setACL(c.path, full)
	}
	// Dateien neben dem Deinstaller: was er lädt, darf niemand ändern.
	for name, ok := range map[string]bool{"version.dll": false, "u.dat": false, "Setup.INI": false, "liesmich.txt": true} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := me.companions(f); err != nil {
			t.Errorf("%s mit geerbten Rechten: %v", name, err)
		}
		setACL(p, full+"(A;;0x2;;;BU)")
		if err := me.companions(f); (err == nil) != ok {
			t.Errorf("%s änderbar: %v", name, err)
		}
		if err := me.Path(f); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// Rechte am Registry-Schlüssel: die Vorgaben von Windows und von Windows
// Installer sind sicher, jedes Schreibrecht für andere nicht.
func TestKeyRights(t *testing.T) {
	g := SystemGuard()
	ts := Guard{Trusted: append(SystemGuard().Trusted, terminalUser)}
	for name, c := range map[string]struct {
		g    Guard
		sddl string
		ok   bool
	}{
		"MSI ab Werk":              {g, "O:BAG:SYD:P(A;OICI;CCSWRPWPRC;;;WD)(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", true},
		"geerbt, TS aus":           {ts, "O:SYG:SYD:AI(A;ID;KR;;;BU)(A;ID;KA;;;BA)(A;CIIOID;GA;;;CO)(A;ID;CCDCLCSWRPSDRC;;;S-1-5-13)", true},
		"geerbt, TS an":            {g, "O:SYG:SYD:AI(A;ID;KR;;;BU)(A;ID;KA;;;BA)(A;ID;CCDCLCSWRPSDRC;;;S-1-5-13)", false},
		"Nutzer darf Werte setzen": {ts, "O:BAG:SYD:P(A;;KA;;;BA)(A;;KW;;;BU)", false},
		"Vollzugriff für alle":     {ts, "O:BAG:SYD:P(A;;KA;;;WD)", false},
		"Unterschlüssel anlegen":   {ts, "O:BAG:SYD:P(A;;KA;;;BA)(A;;LC;;;AU)", false},
		"Besitzer ist ein Nutzer":  {ts, "O:BUG:SYD:P(A;;KA;;;BA)", false},
		"ohne DACL":                {ts, "O:BAG:SYD:NO_ACCESS_CONTROL", false},
		"verweigert statt erlaubt": {ts, "O:BAG:SYD:P(D;;KA;;;BU)(A;;KA;;;BA)", true},
	} {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.g.check(sd, keyMask, "x"); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nur lesend auf dem PC, der den Test ausführt: Jeder Eintrag lässt sich
// einstufen, und die Grenzen halten.
func TestRealRegistry(t *testing.T) {
	list, err := (WinRegistry{}).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Skip("keine Programme")
	}
	g := SystemGuard()
	s := &Software{Reg: WinRegistry{}, Path: filepath.Join(t.TempDir(), "s.json"), Own: OwnProduct, Safe: g.Safe}
	count, sized, folders := map[string]int{}, 0, 0
	for _, e := range list {
		p := protocol.InventoryPackage{ID: e.ID, Name: protocol.CleanField(e.Name)}
		s.Annotate(&p, e.ID)
		if err := (protocol.Inventory{CollectedAt: time.Now(), Packages: []protocol.InventoryPackage{p}}).Validate(); err != nil {
			t.Errorf("%s: %v", e.ID, err)
		}
		count[p.Removal]++
		if p.Size > 0 {
			sized++
		} else if _, ok := Folder(e.InstallLocation); ok {
			folders++
		}
		if p.Removal == protocol.RemovalUnsafe {
			_, _, err := s.plan(e)
			t.Logf("unsicher: %s: %v", e.Name, err)
		} else if p.Removal == protocol.RemovalNoQuiet && e.QuietUninstall != "" {
			_, _, err := s.plan(e)
			t.Logf("nicht still: %s: %s: %v", e.Name, e.QuietUninstall, err)
		}
	}
	t.Logf("%d Einträge, %d mit Größe, %d weitere messbar, Entfernbarkeit %v", len(list), sized, folders, count)
}
