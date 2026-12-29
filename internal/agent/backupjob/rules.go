package backupjob

import (
	"fmt"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Source ist die Quelle eines Ausschlusses (Datensicherung-Plan,
// Abschnitt 5). Treffen mehrere zu, zählt die erste in dieser Reihenfolge.
type Source int

const (
	SrcFixed     Source = iota + 1 // fest im Agent
	SrcMicrosoft                   // FilesNotToBackup, FilesNotToSnapshot
	SrcMarker                      // bestätigte .winfleet-nobackup
	SrcRule                        // Regel im Webinterface
)

func (s Source) String() string {
	switch s {
	case SrcFixed:
		return "fixed"
	case SrcMicrosoft:
		return "microsoft"
	case SrcMarker:
		return "marker"
	case SrcRule:
		return "rule"
	}
	return "?"
}

// Profile ist ein Nutzerprofil, etwa C:\Users\anna.
type Profile struct {
	Drive byte     // Laufwerksbuchstabe in Großbuchstaben
	Dir   []string // Ordner ab der Wurzel, etwa Users, anna
}

// ParseProfile zerlegt einen Profilpfad wie C:\Users\anna.
func ParseProfile(p string) (Profile, bool) {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || !isLetter(p[0]) {
		return Profile{}, false
	}
	dir := splitComps(p[3:])
	if len(dir) == 0 {
		return Profile{}, false
	}
	return Profile{Drive: upper(p[0]), Dir: dir}, true
}

// MatchConfig sind die Eingaben der Regeln eines Laufs.
type MatchConfig struct {
	SystemDrive byte // Laufwerk von Windows, etwa 'C'
	SystemDirs  bool // Windows und Program Files* sichern (S5)
	Profiles    []Profile
	// AgentDir ist der Datenordner des Agents (Zertifikat, Schlüssel,
	// Zustand). Er gehört nicht in die Sicherung: Ein zurückgespielter
	// Schlüssel gäbe dem PC eine zweite Identität.
	AgentDir  string
	Microsoft []MSEntry
	Rules     []string // aus der Sicherungs-Policy, schon geprüft
}

// rule ist ein Ausschluss in einheitlicher Form.
type rule struct {
	src   Source
	label string // für den Bericht
	id    int    // Index in Matcher.rules
	drive byte   // 0: jedes Volume
	// dir sind die Ordner ab der Wurzel in Kleinbuchstaben, mit * und ?
	// nur in festen Regeln und den Listen von Microsoft.
	dir []string
	// pattern ist der Dateiname in Kleinbuchstaben; leer heißt ganzer Ordner.
	pattern   string
	recursive bool // pattern gilt auch in Unterordnern
	uncounted bool // Inhalt nicht zählen, siehe systemRules
}

// Matcher entscheidet, was ausgenommen ist.
type Matcher struct {
	rules []*rule
}

// Rule liefert Quelle und Beschreibung eines Ausschlusses.
func (m *Matcher) Rule(id int) (Source, string) { return m.rules[id].src, m.rules[id].label }

// Uncounted sagt, dass der Lauf den Inhalt des Ordners nicht zählt.
func (m *Matcher) Uncounted(id int) bool { return m.rules[id].uncounted }

// Len ist die Zahl der Ausschlüsse.
func (m *Matcher) Len() int { return len(m.rules) }

// Feste Ausschlüsse (Quelle 1). Pfade ohne Laufwerk gelten auf jedem Volume,
// "sys:" nur auf dem Laufwerk von Windows, "profil:" in jedem Nutzerprofil.
var fixedRules = []string{
	`\pagefile.sys`, `\hiberfil.sys`, `\swapfile.sys`,
	`\System Volume Information\`, `\$Recycle.Bin\`,
	`sys:\Windows\Temp\`,
	`sys:\Windows\SoftwareDistribution\`,
	`sys:\Users\*\AppData\Local\Temp\`,
	`profil:AppData\Local\Temp\`,
	`profil:AppData\Local\Google\Chrome\User Data\*\Cache\`,
	`profil:AppData\Local\Google\Chrome\User Data\*\Code Cache\`,
	`profil:AppData\Local\Google\Chrome\User Data\*\GPUCache\`,
	`profil:AppData\Local\Microsoft\Edge\User Data\*\Cache\`,
	`profil:AppData\Local\Microsoft\Edge\User Data\*\Code Cache\`,
	`profil:AppData\Local\Microsoft\Edge\User Data\*\GPUCache\`,
	`profil:AppData\Local\Mozilla\Firefox\Profiles\*\cache2\`,
}

// systemRules nimmt S5 aus, wenn SystemDirs nicht gesetzt ist. Der Lauf zählt
// ihren Inhalt nicht: Bei weit über 100000 Dateien hielt das jeden Lauf bis zu
// mehrere Minuten auf, nur für zwei Zahlen im Bericht.
var systemRules = []string{`sys:\Windows\`, `sys:\Program Files*\`}

// NewMatcher baut die Regeln eines Laufs.
func NewMatcher(c MatchConfig) (*Matcher, error) {
	m := &Matcher{}
	add := func(r rule) {
		r.id = len(m.rules)
		r.dir = lowerAll(r.dir)
		r.pattern = strings.ToLower(r.pattern)
		if r.pattern == "*.*" {
			r.pattern = "*"
		}
		if r.recursive && r.pattern == "*" {
			r.pattern = "" // alle Dateien in allen Unterordnern: der ganze Ordner
		}
		m.rules = append(m.rules, &r)
	}
	addFixed := func(s string) {
		label := s
		sys := strings.HasPrefix(s, "sys:")
		prof := strings.HasPrefix(s, "profil:")
		s = strings.TrimPrefix(strings.TrimPrefix(s, "sys:"), "profil:")
		whole := strings.HasSuffix(s, `\`)
		comps := splitComps(s)
		var pat string
		if !whole {
			pat, comps = comps[len(comps)-1], comps[:len(comps)-1]
		}
		switch {
		case prof:
			for _, p := range c.Profiles {
				add(rule{src: SrcFixed, label: `{Profil}\` + strings.TrimSuffix(s, `\`), drive: p.Drive,
					dir: append(clone(p.Dir), comps...), pattern: pat})
			}
		case sys:
			if c.SystemDrive != 0 {
				add(rule{src: SrcFixed, label: string(c.SystemDrive) + ":" + strings.TrimSuffix(label[4:], `\`), drive: c.SystemDrive, dir: comps, pattern: pat})
			}
		default:
			add(rule{src: SrcFixed, label: strings.TrimSuffix(s, `\`), dir: comps, pattern: pat})
		}
	}
	for _, s := range fixedRules {
		addFixed(s)
	}
	if !c.SystemDirs {
		n := len(m.rules)
		for _, s := range systemRules {
			addFixed(s)
		}
		for _, r := range m.rules[n:] {
			r.uncounted = true
		}
	}
	if c.AgentDir != "" {
		if p, ok := ParseProfile(c.AgentDir); ok {
			add(rule{src: SrcFixed, label: c.AgentDir, drive: p.Drive, dir: p.Dir})
		}
	}
	for _, e := range c.Microsoft {
		r := rule{src: SrcMicrosoft, label: e.Label(), drive: e.Drive, dir: e.Dir, pattern: e.Pattern, recursive: e.Recursive}
		if e.Profile {
			for _, p := range c.Profiles {
				r2 := r
				r2.drive, r2.dir = p.Drive, append(clone(p.Dir), e.Dir...)
				add(r2)
			}
			continue
		}
		add(r)
	}
	for _, s := range c.Rules {
		br, err := protocol.ParseBackupRule(s)
		if err != nil {
			return nil, fmt.Errorf("Regel %q: %w", s, err)
		}
		r := rule{src: SrcRule, label: s, dir: br.Dir, pattern: br.Pattern, recursive: br.Pattern != ""}
		switch br.Kind {
		case protocol.RuleType:
			r.recursive = true
		case protocol.RuleDrive:
			r.drive = br.Drive
		case protocol.RuleProfile:
			for _, p := range c.Profiles {
				r2 := r
				r2.drive, r2.dir = p.Drive, append(clone(p.Dir), br.Dir...)
				add(r2)
			}
			continue
		}
		add(r)
	}
	return m, nil
}

// Dir prüft, ob der Ordner (Teile in Kleinbuchstaben) ganz ausgenommen ist,
// nur mit Regeln der Quellen von bis bis. Volumes ohne Buchstaben haben
// drive 0; Regeln mit Laufwerk gelten dort nicht.
func (m *Matcher) Dir(drive byte, comps []string, from, to Source) (int, bool) {
	for _, r := range m.rules {
		if r.src < from || r.src > to || (r.drive != 0 && r.drive != drive) {
			continue
		}
		switch {
		case r.pattern == "":
			if len(comps) == len(r.dir) && compsMatch(r.dir, comps) {
				return r.id, true
			}
		case !hasWild(r.pattern):
			// Ein fester Name in den Listen von Microsoft kann auch ein
			// Ordner sein.
			if len(comps) == len(r.dir)+1 && compsMatch(r.dir, comps[:len(r.dir)]) && comps[len(r.dir)] == r.pattern {
				return r.id, true
			}
		}
	}
	return 0, false
}

// Volume prüft, ob eine Regel aus dem Webinterface das ganze Laufwerk
// ausnimmt, etwa F:\. Dir sieht der Lauf erst ab dem ersten Ordner.
func (m *Matcher) Volume(drive byte) (int, bool) { return m.Dir(drive, nil, SrcRule, SrcRule) }

// FileRules liefert die Regeln für Dateien, die im Ordner gelten. Eine
// Regel aus dem Webinterface in Ordnerform trifft auch eine Datei mit genau
// diesem Pfad, etwa D:\Daten\geheim.txt; so wirkt der Ausschluss nach dem
// Entfernen einer Datei (I20).
func (m *Matcher) FileRules(drive byte, comps []string) []*rule {
	var out []*rule
	for _, r := range m.rules {
		if r.drive != 0 && r.drive != drive {
			continue
		}
		if r.pattern == "" {
			if r.src == SrcRule && len(r.dir) == len(comps)+1 && compsMatch(r.dir[:len(comps)], comps) {
				out = append(out, r)
			}
			continue
		}
		if len(comps) < len(r.dir) {
			continue
		}
		if !r.recursive && len(comps) != len(r.dir) {
			continue
		}
		if compsMatch(r.dir, comps[:len(r.dir)]) {
			out = append(out, r)
		}
	}
	return out
}

// File prüft eine Datei (Name in Kleinbuchstaben) gegen die Regeln des
// Ordners.
func File(rules []*rule, name string) (int, bool) {
	for _, r := range rules {
		if r.pattern == "" {
			if r.dir[len(r.dir)-1] == name {
				return r.id, true
			}
			continue
		}
		if glob(r.pattern, name) {
			return r.id, true
		}
	}
	return 0, false
}

func compsMatch(pat, comps []string) bool {
	for i, p := range pat {
		if !glob(p, comps[i]) {
			return false
		}
	}
	return true
}

func hasWild(s string) bool { return strings.ContainsAny(s, "*?") }

// glob vergleicht mit * und ?, ohne Zeichenklassen; beide Seiten in
// Kleinbuchstaben.
func glob(p, s string) bool {
	if !hasWild(p) {
		return p == s
	}
	pr, sr := []rune(p), []rune(s)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(sr) {
		switch {
		case pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]):
			pi++
			si++
		case pi < len(pr) && pr[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

func splitComps(s string) []string {
	var out []string
	for _, c := range strings.Split(s, `\`) {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func lowerAll(s []string) []string {
	out := make([]string, len(s))
	for i, c := range s {
		out[i] = strings.ToLower(c)
	}
	return out
}

func clone(s []string) []string { return append([]string(nil), s...) }

func isLetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 'a' + 'A'
	}
	return b
}
