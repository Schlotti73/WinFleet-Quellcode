package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// PathBackupPolicy liefert dem Agent seine Sicherungs-Policy (I5, mTLS).
//
// Sie ist ein eigenes Dokument neben PathPolicy, weil Agents die bestehende
// Policy streng lesen. Der Agent fragt sie nur ab, wenn der Server in der
// Antwort auf Heartbeat oder Poll eine Version nennt; das tut er nur für
// Agents ab MinAgentBackup mit eingeschalteter Sicherung. Ohne Version
// sichert der Agent nichts (E21, I1).
//
// Wie die bestehende Policy enthält sie nur Daten aus festen Feldern. Ein
// übernommener Server kann damit nur weniger sichern lassen oder den
// Zeitpunkt verschieben, nichts hinzunehmen, was der Agent fest ausnimmt.
// Einzige Lockerung ist DefenderExclusion; was sie ausnimmt und wie lange,
// legt der Agent fest.
const PathBackupPolicy = "/v1/backup/policy"

// MinAgentBackup ist die erste Agent-Version mit Sicherungslauf (E22).
// Älteren Agents nennt der Server keine Sicherungs-Policy und bietet keine
// backup.*-Befehle an.
const MinAgentBackup = "0.10.0"

// MinAgentDefenderExclusion ist die erste Agent-Version mit
// BackupPolicy.DefenderExclusion.
const MinAgentDefenderExclusion = "0.10.1"

// MinAgentBackupCancel ist die erste Agent-Version mit backup.cancel (E38).
// Ältere lehnen den Befehl ab, darum bietet ihn der Server dort nicht an.
const MinAgentBackupCancel = "0.10.2"

// Grenzen der Sicherungs-Policy (Datensicherung-Plan, Abschnitt 5).
const (
	MaxBackupRules       = 200
	MaxBackupRuleLen     = 260
	MaxBackupMarkers     = 100
	MaxBackupMarkerPath  = 1024
	MaxRepoVolumes       = 4
	MaxBandwidthKBps     = 10_000_000 // 10 GB/s, praktisch ohne Grenze
	DefaultFullReadDays  = 30         // I22: einmal im Monat alles lesen
	MaxFullReadDays      = 31
	MaxBackupPolicyBytes = 256 << 10
)

// Marker ist eine im Webinterface bestätigte Markierungsdatei
// .winfleet-nobackup (I13). Der Agent überspringt den Ordner nur, wenn
// Volume, Pfad und SHA-256 der Datei passen.
type Marker struct {
	// Volume ist die GUID des Volumes in Kleinbuchstaben, ohne Klammern.
	Volume string `json:"volume"`
	// Path ist der Ordner mit der Datei, ab der Wurzel des Volumes
	// (`\` für die Wurzel selbst, sonst `\Users\anna\Spiele`).
	Path string `json:"path"`
	// SHA256 ist der Hash der Markierungsdatei in Kleinbuchstaben.
	SHA256 string `json:"sha256"`
}

// Werte von BackupPolicy.DefenderExclusion.
const (
	DefenderFirst  = "first"  // nur solange der PC noch keinen Stand hat
	DefenderAlways = "always" // bei jeder Sicherung
)

// BackupPolicy ist die aufgelöste Sicherungs-Policy eines PCs.
type BackupPolicy struct {
	Version string `json:"version"`
	// Windows sind die Sicherungsfenster in der lokalen Zeit des PCs (S9),
	// unabhängig vom Wartungsfenster. Leer: nur „Jetzt sichern“.
	Windows        []Window `json:"windows"`
	CatchUpMinutes int      `json:"catch_up_minutes"`
	// SystemDirs nimmt Windows und Program Files* in die Sicherung auf
	// (S5, je Gruppe umschaltbar; Vorgabe aus).
	SystemDirs bool `json:"system_dirs"`
	// Rules sind die Ausschlüsse aus dem Webinterface (I13, Quelle 4). Sie
	// nehmen nur aus, nie hinzu; Form siehe ParseBackupRule.
	Rules []string `json:"rules"`
	// Markers sind die bestätigten Markierungsdateien des PCs (I13, Quelle 3).
	Markers []Marker `json:"markers"`
	// RepoVolumes sind die Volume-GUIDs von Repository und zweiter Kopie.
	// Nur auf diesen Volumes nimmt die Kennungsdatei des Repositorys das
	// ganze Volume aus (I13).
	RepoVolumes []string `json:"repo_volumes"`
	// BandwidthKBps begrenzt den Upload; 0 heißt ohne Grenze (S7).
	BandwidthKBps int `json:"bandwidth_kbps"`
	// HyperV sichert die VMs des Hosts mit allem für einen anderen Host (S6).
	HyperV bool `json:"hyperv"`
	// Metered erlaubt Sicherungen über eine getaktete Verbindung (I14).
	Metered bool `json:"metered"`
	// FullReadDays ist der Abstand, in dem der Agent alle Dateien neu liest
	// statt unveränderte aus dem letzten Manifest zu übernehmen (I22).
	FullReadDays int `json:"full_read_days"`
	// GuardianKey ist der öffentliche X25519-Schlüssel für die
	// Guardian-Zertifikate (I24), 64 Hex-Zeichen; leer, solange das
	// Repository keinen hat. Ohne ihn sichert der Agent keine
	// Guardian-Zertifikate.
	GuardianKey string `json:"guardian_key,omitempty"`
	// DefenderExclusion sagt, bei welchen Läufen der Agent seine eigene Datei
	// als Prozess-Ausnahme bei Defender einträgt (E37): Defender*. Der Server
	// nennt es immer, aber erst ab MinAgentDefenderExclusion, denn ältere
	// Agents lehnen eine Policy mit unbekanntem Feld ab. Leer heißt also: Der
	// Server kennt es nicht. Dann gibt es keine Ausnahme, und der Agent darf
	// auch im Bericht nichts davon schreiben.
	DefenderExclusion string `json:"defender_exclusion,omitempty"`
}

// DefaultBackupPolicy gilt, wenn die Sicherung eingeschaltet, aber nichts
// weiter eingestellt ist: kein Fenster, also nur „Jetzt sichern“.
func DefaultBackupPolicy() BackupPolicy {
	p := BackupPolicy{Windows: []Window{}, CatchUpMinutes: DefaultCatchUp, Rules: []string{}, Markers: []Marker{},
		RepoVolumes: []string{}, FullReadDays: DefaultFullReadDays}
	p.Version = p.Hash()
	return p
}

// Hash ist die Version: SHA-256 über den Inhalt ohne Version, gekürzt.
func (p BackupPolicy) Hash() string {
	p.Version = ""
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

var (
	reVolumeGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reSHA256     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reX25519     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidVolumeGUID meldet, ob s eine Volume-GUID in Kleinbuchstaben ohne
// Klammern ist.
func ValidVolumeGUID(s string) bool { return reVolumeGUID.MatchString(s) }

// Validate prüft Form und Grenzen. Der Agent prüft jede empfangene
// Sicherungs-Policy selbst und behält bei einem Fehler die alte.
func (p BackupPolicy) Validate() error {
	if p.Windows == nil || p.Rules == nil || p.Markers == nil || p.RepoVolumes == nil {
		return errors.New("windows, rules, markers und repo_volumes müssen Listen sein")
	}
	if len(p.Windows) > MaxWindows {
		return fmt.Errorf("windows: mehr als %d", MaxWindows)
	}
	for i, w := range p.Windows {
		if err := w.Validate(); err != nil {
			return fmt.Errorf("windows[%d]: %w", i, err)
		}
	}
	if p.CatchUpMinutes < 0 || p.CatchUpMinutes > 240 {
		return errors.New("catch_up_minutes: außerhalb 0..240")
	}
	switch p.DefenderExclusion {
	case "", DefenderFirst, DefenderAlways:
	default:
		return fmt.Errorf("defender_exclusion: %q unbekannt", truncate(p.DefenderExclusion))
	}
	if len(p.Rules) > MaxBackupRules {
		return fmt.Errorf("rules: mehr als %d", MaxBackupRules)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if _, err := ParseBackupRule(r); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		k := strings.ToLower(r)
		if seen[k] {
			return fmt.Errorf("rules[%d]: doppelt", i)
		}
		seen[k] = true
	}
	if len(p.Markers) > MaxBackupMarkers {
		return fmt.Errorf("markers: mehr als %d", MaxBackupMarkers)
	}
	seenM := map[Marker]bool{}
	for i, m := range p.Markers {
		if err := m.Validate(); err != nil {
			return fmt.Errorf("markers[%d]: %w", i, err)
		}
		k := Marker{Volume: m.Volume, Path: strings.ToLower(m.Path), SHA256: m.SHA256}
		if seenM[k] {
			return fmt.Errorf("markers[%d]: doppelt", i)
		}
		seenM[k] = true
	}
	if len(p.RepoVolumes) > MaxRepoVolumes {
		return fmt.Errorf("repo_volumes: mehr als %d", MaxRepoVolumes)
	}
	seenV := map[string]bool{}
	for i, v := range p.RepoVolumes {
		if !ValidVolumeGUID(v) || seenV[v] {
			return fmt.Errorf("repo_volumes[%d]: keine Volume-GUID oder doppelt", i)
		}
		seenV[v] = true
	}
	if p.BandwidthKBps < 0 || p.BandwidthKBps > MaxBandwidthKBps {
		return fmt.Errorf("bandwidth_kbps: außerhalb 0..%d", MaxBandwidthKBps)
	}
	if p.FullReadDays < 1 || p.FullReadDays > MaxFullReadDays {
		return fmt.Errorf("full_read_days: außerhalb 1..%d", MaxFullReadDays)
	}
	if p.GuardianKey != "" && !reX25519.MatchString(p.GuardianKey) {
		return errors.New("guardian_key: kein X25519-Schlüssel (64 Hex-Zeichen)")
	}
	if p.Version != p.Hash() {
		return errors.New("version passt nicht zum Inhalt")
	}
	return nil
}

// Validate prüft eine Markierung.
func (m Marker) Validate() error {
	if !ValidVolumeGUID(m.Volume) {
		return errors.New("volume: keine Volume-GUID")
	}
	if !reSHA256.MatchString(m.SHA256) {
		return errors.New("sha256: kein SHA-256 in Kleinbuchstaben")
	}
	if m.Path == `\` {
		return nil
	}
	if !strings.HasPrefix(m.Path, `\`) || len(m.Path) > MaxBackupMarkerPath {
		return errors.New(`path: muss mit \ beginnen und höchstens 1024 Byte lang sein`)
	}
	for _, c := range strings.Split(m.Path[1:], `\`) {
		if err := pathComponent(c, false); err != nil {
			return fmt.Errorf("path: %w", err)
		}
	}
	return nil
}

// Grundformen einer Regel im Webinterface (Datensicherung-Plan, Quelle 4).
const (
	RuleType    = "type"    // *.iso: Dateityp auf allen Volumes
	RuleDrive   = "drive"   // D:\Spiele, D:\Projekte\*.iso
	RuleVolume  = "volume"  // \Ordner, \Ordner\*.iso: auf jedem Volume
	RuleProfile = "profile" // {Profil}\Downloads, {Profil}\Downloads\*.iso
)

// ProfileToken steht in einer Regel für jedes Nutzerprofil.
const ProfileToken = "{Profil}"

// BackupRule ist eine zerlegte Regel. Jede Ordnerform gilt mit allen
// Unterordnern und trifft auch eine Datei mit genau diesem Pfad (I20, ab
// Agent 0.10.0); mit Pattern nimmt sie nur passende Dateien im Ordner und
// darunter aus.
type BackupRule struct {
	Kind    string
	Drive   byte     // Laufwerksbuchstabe in Großbuchstaben bei RuleDrive
	Dir     []string // Ordner unterhalb der Basis
	Pattern string   // Dateiname mit * und ?, leer: ganzer Ordner
}

// ParseBackupRule prüft und zerlegt eine Regel. Platzhalter gibt es nur im
// letzten Teil, nichts mit `..`, keine `/`, höchstens 260 Byte.
func ParseBackupRule(s string) (BackupRule, error) {
	var r BackupRule
	if s == "" || len(s) > MaxBackupRuleLen || !utf8.ValidString(s) || !printable(s) {
		return r, errors.New("leer, zu lang, kein UTF-8 oder Steuerzeichen")
	}
	if strings.TrimSpace(s) != s || strings.Contains(s, "/") {
		return r, errors.New("Leerzeichen am Rand oder / (bitte \\ verwenden)")
	}
	var rest string
	switch {
	case strings.HasPrefix(s, ProfileToken):
		r.Kind, rest = RuleProfile, strings.TrimPrefix(s, ProfileToken)
		if rest != "" {
			if !strings.HasPrefix(rest, `\`) {
				return r, errors.New(`nach {Profil} folgt \`)
			}
			rest = rest[1:]
		}
	case !strings.Contains(s, `\`):
		r.Kind = RuleType
		if err := pathComponent(s, true); err != nil {
			return r, err
		}
		if !strings.ContainsAny(s, "*?") {
			return r, errors.New("Dateityp braucht einen Platzhalter, etwa *.iso")
		}
		if strings.Trim(s, "*?.") == "" {
			return r, errors.New("Muster ohne festen Teil")
		}
		r.Pattern = s
		return r, nil
	case len(s) >= 3 && s[1] == ':' && s[2] == '\\' && isLetter(s[0]):
		r.Kind, r.Drive, rest = RuleDrive, upper(s[0]), s[3:]
	case strings.HasPrefix(s, `\\`):
		return r, errors.New("keine Netzwerkpfade")
	case strings.HasPrefix(s, `\`):
		r.Kind, rest = RuleVolume, s[1:]
		if rest == "" {
			return r, errors.New(`\ allein wäre alles`)
		}
	default:
		return r, errors.New(`Form: *.iso, D:\Ordner, \Ordner oder {Profil}\Ordner`)
	}
	if rest == "" {
		return r, nil // ganzes Laufwerk oder ganzes Profil
	}
	parts := strings.Split(rest, `\`)
	for i, c := range parts {
		last := i == len(parts)-1
		if err := pathComponent(c, last); err != nil {
			return r, err
		}
		if last && strings.ContainsAny(c, "*?") {
			if strings.Trim(c, "*?.") == "" {
				return r, errors.New("Muster ohne festen Teil")
			}
			r.Pattern = c
		} else {
			r.Dir = append(r.Dir, c)
		}
	}
	if r.Kind == RuleVolume && len(r.Dir) == 0 {
		return r, errors.New(`\*.iso wäre ein Dateityp: bitte *.iso`)
	}
	return r, nil
}

// Broad meldet eine Regel, die ein ganzes Laufwerk, ein ganzes Profil oder
// \Users trifft. Sie braucht im Webinterface das Passwort (I16).
func (r BackupRule) Broad() bool {
	if r.Pattern != "" {
		return false
	}
	switch r.Kind {
	case RuleDrive, RuleProfile:
		if len(r.Dir) == 0 {
			return true
		}
	}
	return (r.Kind == RuleDrive || r.Kind == RuleVolume) && len(r.Dir) == 1 && strings.EqualFold(r.Dir[0], "Users")
}

// pathComponent prüft einen Teil eines Pfads. Platzhalter nur, wenn wild.
func pathComponent(c string, wild bool) error {
	if c == "" {
		return errors.New(`leerer Teil (\\ oder \ am Ende)`)
	}
	if c == "." || c == ".." {
		return errors.New(". und .. sind nicht erlaubt")
	}
	if strings.HasSuffix(c, " ") || strings.HasSuffix(c, ".") {
		return fmt.Errorf("%q endet mit Leerzeichen oder Punkt", truncate(c))
	}
	bad := `<>:"|/\`
	if !wild {
		bad += "*?"
	}
	if strings.ContainsAny(c, bad) {
		return fmt.Errorf("%q enthält ein unzulässiges Zeichen (Platzhalter nur im Dateinamen)", truncate(c))
	}
	return nil
}

func isLetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 'a' + 'A'
	}
	return b
}
