package protocol

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestBackupPolicyValidate(t *testing.T) {
	p := DefaultBackupPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Windows = []Window{{Days: []int{0, 1, 2, 3, 4, 5, 6}, Start: "22:00", Minutes: 240}}
	p.Rules = []string{"*.iso", `D:\Spiele`, `\Temp-Daten`, `{Profil}\Downloads\*.iso`}
	p.Markers = []Marker{{Volume: "0b1c2d3e-0000-4000-8000-00112233aabb", Path: `\Users\anna\Spiele`, SHA256: strings.Repeat("ab", 32)},
		{Volume: "0b1c2d3e-0000-4000-8000-00112233aabb", Path: `\`, SHA256: strings.Repeat("cd", 32)}}
	p.RepoVolumes = []string{"aabbccdd-0000-4000-8000-00112233aabb"}
	p.BandwidthKBps, p.HyperV, p.GuardianKey = 50_000, true, strings.Repeat("0f", 32)
	p.Version = p.Hash()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Über JSON und streng gelesen bleibt die Version gleich.
	b, _ := json.Marshal(p)
	var q BackupPolicy
	if err := DecodeStrict(bytes.NewReader(b), &q); err != nil || q.Validate() != nil || q.Version != p.Version {
		t.Fatalf("Rundreise: %v %v", err, q.Validate())
	}
	bad := map[string]func(*BackupPolicy){
		"version":     func(p *BackupPolicy) { p.Version = "falsch" },
		"fenster":     func(p *BackupPolicy) { p.Windows[0].Start = "25:00" },
		"nachholen":   func(p *BackupPolicy) { p.CatchUpMinutes = 500 },
		"regel":       func(p *BackupPolicy) { p.Rules[1] = `D:\..\Windows` },
		"doppelt":     func(p *BackupPolicy) { p.Rules[1] = `*.ISO` },
		"nil":         func(p *BackupPolicy) { p.Rules = nil },
		"volume":      func(p *BackupPolicy) { p.Markers[0].Volume = "{0B1C2D3E-0000-4000-8000-00112233AABB}" },
		"pfad":        func(p *BackupPolicy) { p.Markers[0].Path = `Users\anna` },
		"pfad-punkte": func(p *BackupPolicy) { p.Markers[0].Path = `\Users\..\Windows` },
		"hash":        func(p *BackupPolicy) { p.Markers[0].SHA256 = strings.Repeat("AB", 32) },
		"marker-dop":  func(p *BackupPolicy) { p.Markers[1] = p.Markers[0]; p.Markers[1].Path = `\USERS\anna\Spiele` },
		"repo":        func(p *BackupPolicy) { p.RepoVolumes = []string{"F:"} },
		"bandbreite":  func(p *BackupPolicy) { p.BandwidthKBps = -1 },
		"lesen":       func(p *BackupPolicy) { p.FullReadDays = 0 },
		"schluessel":  func(p *BackupPolicy) { p.GuardianKey = "abc" },
		"viele":       func(p *BackupPolicy) { p.Rules = manyRules(MaxBackupRules + 1) },
	}
	for name, f := range bad {
		q := p
		q.Windows = append([]Window(nil), p.Windows...)
		q.Rules = append([]string(nil), p.Rules...)
		q.Markers = append([]Marker(nil), p.Markers...)
		f(&q)
		if name != "version" {
			q.Version = q.Hash()
		}
		if q.Validate() == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	// Unbekannte Felder lehnt der Agent ab.
	if err := DecodeStrict(strings.NewReader(`{"version":"x","windows":[],"rules":[],"markers":[],"repo_volumes":[],"include":["C:\\"]}`), &q); err == nil {
		t.Error("unbekanntes Feld angenommen")
	}
}

func manyRules(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = `\Ordner` + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + strings.Repeat("y", i/26)
	}
	return out
}

func TestParseBackupRule(t *testing.T) {
	good := map[string]BackupRule{
		"*.iso":                     {Kind: RuleType, Pattern: "*.iso"},
		"Thumbs?.db":                {Kind: RuleType, Pattern: "Thumbs?.db"},
		`D:\Spiele`:                 {Kind: RuleDrive, Drive: 'D', Dir: []string{"Spiele"}},
		`d:\Spiele\Steam Library`:   {Kind: RuleDrive, Drive: 'D', Dir: []string{"Spiele", "Steam Library"}},
		`D:\Projekte\*.iso`:         {Kind: RuleDrive, Drive: 'D', Dir: []string{"Projekte"}, Pattern: "*.iso"},
		`D:\`:                       {Kind: RuleDrive, Drive: 'D'},
		`\Ordner`:                   {Kind: RuleVolume, Dir: []string{"Ordner"}},
		`\Ordner\*.iso`:             {Kind: RuleVolume, Dir: []string{"Ordner"}, Pattern: "*.iso"},
		`{Profil}\Downloads`:        {Kind: RuleProfile, Dir: []string{"Downloads"}},
		`{Profil}\Downloads\*.iso`:  {Kind: RuleProfile, Dir: []string{"Downloads"}, Pattern: "*.iso"},
		`{Profil}`:                  {Kind: RuleProfile},
		`D:\Bilder (alt)\Ä-Ordner`:  {Kind: RuleDrive, Drive: 'D', Dir: []string{"Bilder (alt)", "Ä-Ordner"}},
		`\AppData\Local\Docker\*.x`: {Kind: RuleVolume, Dir: []string{"AppData", "Local", "Docker"}, Pattern: "*.x"},
	}
	for s, want := range good {
		r, err := ParseBackupRule(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if r.Kind != want.Kind || r.Drive != want.Drive || r.Pattern != want.Pattern || strings.Join(r.Dir, "|") != strings.Join(want.Dir, "|") {
			t.Errorf("%q: %+v, erwartet %+v", s, r, want)
		}
	}
	bad := []string{
		"", " *.iso", "*.iso ", "iso", "*", "*.*", "??", `\`, `\\server\share`, `D:`, `D:Spiele`, `D:/Spiele`,
		`D:\..\Windows`, `D:\Spiele\..`, `D:\.\x`, `D:\Spiele\`, `D:\\Spiele`, `D:\Sp*ele\x`, `D:\a<b`, `D:\a|b`,
		`D:\a"b`, "D:\\a\nb", "D:\\a\x00b", `D:\Spiele.`, `D:\Spiele `, `C:\x:stream`, `{Profil}Downloads`, `{Profil}*.iso`,
		`{profil}\x`, `1:\x`, `\*.iso`, `; calc`, `$(calc)`, `D:\` + strings.Repeat("a", MaxBackupRuleLen),
		"\xff\xfe", `\\?\C:\x`,
	}
	for _, s := range bad {
		if _, err := ParseBackupRule(s); err == nil {
			t.Errorf("%q angenommen", s)
		}
	}
}

func TestBackupRuleBroad(t *testing.T) {
	for s, want := range map[string]bool{
		`D:\`: true, `{Profil}`: true, `\Users`: true, `C:\Users`: true, `c:\users`: true,
		`D:\Spiele`: false, `C:\Users\anna`: false, `\Users\*.iso`: false, `*.iso`: false, `{Profil}\Downloads`: false,
	} {
		r, err := ParseBackupRule(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if r.Broad() != want {
			t.Errorf("%q: Broad = %v", s, r.Broad())
		}
	}
}

func TestBackupVersionOnlyForNewAgents(t *testing.T) {
	// Ohne Wert fehlt das Feld ganz: Agents vor MinAgentBackup lesen die
	// Antworten streng und lehnten es sonst ab.
	for _, v := range []any{HeartbeatResponse{PolicyVersion: "x"}, PollResponse{Commands: []Command{}, PolicyVersion: "x"}} {
		b, _ := json.Marshal(v)
		if bytes.Contains(b, []byte("backup")) {
			t.Errorf("Feld ohne Wert gesendet: %s", b)
		}
	}
	if b, _ := json.Marshal(Heartbeat{}); bytes.Contains(b, []byte("backup")) {
		t.Errorf("Heartbeat mit Feld der Sicherung: %s", b)
	}
	if !BackupOff("p", "") || BackupOff("", "") || BackupOff("p", "b") || BackupOff("", "b") {
		t.Error("BackupOff")
	}
}
