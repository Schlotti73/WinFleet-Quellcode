package backupjob

import (
	"strings"
)

// Listen von Microsoft unter
// HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore (Quelle 2).
const (
	ListNotToBackup   = "FilesNotToBackup"
	ListNotToSnapshot = "FilesNotToSnapshot"
)

// MSItem ist ein Eintrag, wie er in der Registry steht.
type MSItem struct {
	List  string // FilesNotToBackup oder FilesNotToSnapshot
	Value string // Name des Werts, meist das Programm
	Text  string // Pfad mit Umgebungsvariablen, * im Namen, " /s"
}

// MSEntry ist ein zerlegter Eintrag.
type MSEntry struct {
	MSItem
	Drive     byte     // 0: jedes Volume
	Profile   bool     // $UserProfile$: in jedem Nutzerprofil
	Dir       []string // Ordner ab der Wurzel
	Pattern   string   // Dateiname mit * und ?; leer: ganzer Ordner
	Recursive bool     // " /s": auch in Unterordnern
}

// Label nennt den Eintrag im Bericht.
func (e MSEntry) Label() string { return e.List + `\` + e.Value + ": " + e.Text }

// ParseMS zerlegt die Einträge. getenv löst %Variablen% auf; als SYSTEM
// zeigen %TEMP% und %UserProfile% auf die Ordner von SYSTEM, deshalb gibt es
// für die Temp-Ordner der Nutzer eine feste Regel. Was sich nicht deuten
// lässt, kommt in bad und nimmt nichts aus.
func ParseMS(items []MSItem, getenv func(string) string) (out []MSEntry, bad []MSItem) {
	for _, it := range items {
		e, ok := parseMS(it, getenv)
		if !ok {
			bad = append(bad, it)
			continue
		}
		out = append(out, e)
	}
	return out, bad
}

func parseMS(it MSItem, getenv func(string) string) (MSEntry, bool) {
	e := MSEntry{MSItem: it}
	s := strings.TrimSpace(it.Text)
	if l := strings.ToLower(s); strings.HasSuffix(l, " /s") {
		e.Recursive, s = true, strings.TrimSpace(s[:len(s)-3])
	}
	s = expandPercent(s, getenv)
	ls := strings.ToLower(s)
	switch {
	case strings.HasPrefix(ls, "$userprofile$"):
		e.Profile, s = true, s[len("$userprofile$"):]
	case strings.HasPrefix(ls, "$allvolumes$"):
		s = s[len("$allvolumes$"):]
	case len(s) >= 3 && s[1] == ':' && s[2] == '\\' && isLetter(s[0]):
		e.Drive, s = upper(s[0]), s[2:]
	case strings.HasPrefix(s, `\\`):
		return e, false // Netzwerkpfad
	}
	if !strings.HasPrefix(s, `\`) || strings.Contains(s, "%") || strings.Contains(s, "/") {
		return e, false
	}
	whole := strings.HasSuffix(s, `\`)
	parts := strings.Split(strings.Trim(s, `\`), `\`)
	if len(parts) == 1 && parts[0] == "" {
		return e, false // die ganze Wurzel nimmt keine Liste aus
	}
	for i, p := range parts {
		if p == "" || p == "." || p == ".." {
			return e, false
		}
		if i < len(parts)-1 && hasWild(p) {
			return e, false // Platzhalter nur im Namen
		}
	}
	if whole {
		e.Dir = parts
		if hasWild(parts[len(parts)-1]) {
			return e, false
		}
	} else {
		e.Dir, e.Pattern = parts[:len(parts)-1], parts[len(parts)-1]
		if e.Pattern == "*" || e.Pattern == "*.*" {
			if len(e.Dir) == 0 && e.Recursive {
				return e, false // \* /s wäre alles
			}
		}
	}
	return e, true
}

// expandPercent löst %NAME% auf. Unbekannte Namen bleiben stehen, der
// Eintrag gilt dann als nicht deutbar.
func expandPercent(s string, getenv func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		name := s[i+1 : i+1+j]
		v := ""
		if name != "" {
			v = getenv(name)
		}
		b.WriteString(s[:i])
		if v == "" {
			b.WriteString(s[i : i+2+j])
		} else {
			b.WriteString(strings.TrimRight(v, `\`))
		}
		s = s[i+2+j:]
	}
}
