package backupjob

import (
	"strings"
	"testing"
)

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		ok   bool
	}{
		{"*.iso", "film.iso", true},
		{"*.iso", "film.iso.bak", false},
		{"*", "", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"*cache*", "gpucache", true},
		{"program files*", "program files (x86)", true},
		{"[x]", "[x]", true},
	} {
		if glob(c.p, c.s) != c.ok {
			t.Errorf("glob(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

func TestParseMS(t *testing.T) {
	env := map[string]string{"windir": `C:\Windows`, "SystemRoot": `C:\Windows`}
	getenv := func(k string) string { return env[k] }
	items := []MSItem{
		{Text: `%windir%\memory.dmp`},
		{Text: `%SystemRoot%\Minidump\* /s`},
		{Text: `$UserProfile$\AppData\Local\Microsoft\Outlook\*.ost /S`},
		{Text: `$AllVolumes$\System Volume Information\*{3808876B-C176-4e48-B7AE-04046E6CC752} /s`},
		{Text: `\Pagefile.sys`},
		{Text: `C:\Daten\`},
		{Text: `%UNBEKANNT%\x`},
		{Text: `\\server\share\x`},
		{Text: `\* /s`},
		{Text: `relativ\x`},
		{Text: `\a\..\b`},
		{Text: `\a*\b`},
	}
	ok, bad := ParseMS(items, getenv)
	if len(ok) != 6 || len(bad) != 6 {
		t.Fatalf("ok %d, bad %d: %+v", len(ok), len(bad), bad)
	}
	if e := ok[0]; e.Drive != 'C' || strings.Join(e.Dir, `\`) != "Windows" || e.Pattern != "memory.dmp" || e.Recursive {
		t.Errorf("memory.dmp: %+v", e)
	}
	if e := ok[2]; !e.Profile || e.Pattern != "*.ost" || !e.Recursive {
		t.Errorf("Outlook: %+v", e)
	}
	if e := ok[5]; e.Drive != 'C' || e.Pattern != "" || strings.Join(e.Dir, `\`) != "Daten" {
		t.Errorf("Ordner: %+v", e)
	}
}

func TestMatcher(t *testing.T) {
	ms, _ := ParseMS([]MSItem{{Text: `\Daten\*.tmp /s`}, {Text: `C:\Windows\Minidump\* /s`}, {Text: `\Logs\fest.log`}},
		func(string) string { return "" })
	m, err := NewMatcher(MatchConfig{SystemDrive: 'C', Profiles: []Profile{{Drive: 'C', Dir: []string{"Users", "anna"}}},
		AgentDir: `C:\ProgramData\wus`, Microsoft: ms,
		Rules: []string{`*.iso`, `D:\Spiele`, `\Projekte\*.vhdx`, `{Profil}\Downloads`, `D:\Daten\geheim.txt`}})
	if err != nil {
		t.Fatal(err)
	}
	dir := func(drive byte, p string) string {
		id, ok := m.Dir(drive, lowerAll(splitComps(p)), SrcFixed, SrcRule)
		if !ok {
			return ""
		}
		_, l := m.Rule(id)
		return l
	}
	for _, c := range []struct {
		drive byte
		path  string
		want  string
	}{
		{'C', `Windows`, `C:\Windows`},
		{'D', `Windows`, ``},
		{'C', `Program Files (x86)`, `C:\Program Files*`},
		{'C', `ProgramData\wus`, `C:\ProgramData\wus`},
		{'C', `Users\anna\Downloads`, `{Profil}\Downloads`},
		{'C', `Users\bert\Downloads`, ``},
		{'C', `Users\bert\AppData\Local\Temp`, `C:\Users\*\AppData\Local\Temp`},
		{'C', `Users\anna\AppData\Local\Google\Chrome\User Data\Default\Cache`, `{Profil}\AppData\Local\Google\Chrome\User Data\*\Cache`},
		{'D', `Spiele`, `D:\Spiele`},
		{'E', `Spiele`, ``},
		{'E', `System Volume Information`, `\System Volume Information`},
		{'E', `Logs\fest.log`, `FilesNotToBackup\: \Logs\fest.log`},
		{0, `Spiele`, ``},
	} {
		got := dir(c.drive, c.path)
		got = strings.Replace(got, "FilesNotToBackup", "", 1)
		want := strings.Replace(c.want, "FilesNotToBackup", "", 1)
		if got != want {
			t.Errorf("%c:%s: %q, erwartet %q", c.drive, c.path, got, want)
		}
	}
	file := func(drive byte, dirp, name string) bool {
		_, ok := File(m.FileRules(drive, lowerAll(splitComps(dirp))), strings.ToLower(name))
		return ok
	}
	for _, c := range []struct {
		drive     byte
		dir, name string
		want      bool
	}{
		{'E', `irgendwo\tief`, "Film.ISO", true},
		{'E', `Projekte\a\b`, "disk.vhdx", true},
		{'E', `Projekte`, "notiz.txt", false},
		{'E', `Daten\x`, "a.tmp", true},
		{'E', ``, "pagefile.sys", true},
		{'E', `x`, "pagefile.sys", false},
		{'E', `Logs`, "fest.log", true},
		{'E', `Logs\alt`, "fest.log", false},
		{'C', `Users\anna\Outlook`, "archiv.pst", false},
		// Ordnerform aus dem Webinterface trifft die Datei genau dieses
		// Pfads (I20), feste Ordner nicht.
		{'D', `Daten`, "Geheim.TXT", true},
		{'D', `Daten\x`, "geheim.txt", false},
		{'E', `Daten`, "geheim.txt", false},
		{'D', ``, "Spiele", true},
		{'C', ``, "Windows", false},
	} {
		if got := file(c.drive, c.dir, c.name); got != c.want {
			t.Errorf("%c:%s\\%s: %v", c.drive, c.dir, c.name, got)
		}
	}
	// Nur Windows und Program Files* bleiben ungezählt.
	for i := 0; i < m.Len(); i++ {
		_, label := m.Rule(i)
		if want := label == `C:\Windows` || label == `C:\Program Files*`; m.Uncounted(i) != want {
			t.Errorf("%s ungezählt: %v", label, !want)
		}
	}
	// SystemDirs nimmt Windows wieder auf, die festen Temp-Ordner nicht.
	m2, _ := NewMatcher(MatchConfig{SystemDrive: 'C', SystemDirs: true})
	if _, ok := m2.Dir('C', []string{"windows"}, SrcFixed, SrcRule); ok {
		t.Error("Windows trotz SystemDirs ausgenommen")
	}
	if _, ok := m2.Dir('C', []string{"windows", "temp"}, SrcFixed, SrcRule); !ok {
		t.Error(`C:\Windows\Temp nicht ausgenommen`)
	}
}
