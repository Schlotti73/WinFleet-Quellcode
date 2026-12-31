package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// PathPolicy liefert dem Agent seine aufgelöste Policy (mTLS): Wartungsfenster,
// Teile eines geplanten Laufs, Verschieben bei angemeldetem Nutzer,
// Neustart-Regel und Ausnahmen (E11, E12, E15, E16).
//
// Die Policy ist kein Befehl: Sie enthält nur Daten aus festen Feldern und
// kann nichts auslösen, was nicht schon run.now oder system.reboot kann. Der
// Agent speichert sie lokal und arbeitet damit auch ohne Server.
const PathPolicy = "/v1/policy"

// Neustart-Regeln (E15).
const (
	RebootWhenNoUser   = "when_no_user"
	RebootAlwaysWarn   = "always_with_warning"
	RebootNever        = "never"
	DefaultRebootRule  = RebootWhenNoUser
	DefaultCatchUp     = 10 // Minuten nach dem Start
	DefaultMaxDeferral = 3
)

// Arten und Herkunft von Ausnahmen (E16).
const (
	ExclusionPackage = "package"
	ExclusionKB      = "kb"
	// ExclusionUpdate nennt eine UpdateID von Microsoft, für Updates ohne
	// KB-Nummer wie Treiber (E48). Nur für Agents ab MinAgentUpdateChoice,
	// ältere lehnen die ganze Policy ab.
	ExclusionUpdate = "update"

	SourceGlobal = "global"
	SourceGroup  = "group"
	SourcePC     = "pc"
)

// Grenzen der Policy.
const (
	MaxWindows       = 14
	MaxExclusions    = 2000
	MaxPolicyBytes   = 512 << 10
	MinWindowMinutes = 30
	MaxWindowMinutes = 24 * 60
	maxReason        = 300
)

var reClock = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Window ist ein wöchentliches Wartungsfenster in der lokalen Zeit des PCs.
// Days: 0 = Sonntag bis 6 = Samstag (wie time.Weekday). Ein Fenster darf über
// Mitternacht reichen.
type Window struct {
	Days    []int  `json:"days"`
	Start   string `json:"start"` // HH:MM
	Minutes int    `json:"minutes"`
}

// Exclusion ist eine wirksame Ausnahme. Freigaben, die eine allgemeinere
// Ausnahme aufheben, löst der Server auf; der Agent sieht nur, was gilt.
type Exclusion struct {
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	Reason string    `json:"reason,omitempty"`
	Until  time.Time `json:"until,omitzero"`
	Source string    `json:"source"`
}

// Policy ist die aufgelöste Einstellung eines PCs.
type Policy struct {
	Version        string      `json:"version"`
	Windows        []Window    `json:"windows"`
	Parts          []Part      `json:"parts"`
	CatchUpMinutes int         `json:"catch_up_minutes"`
	DeferWhenUser  bool        `json:"defer_when_user"`
	MaxDeferrals   int         `json:"max_deferrals"`
	Reboot         string      `json:"reboot"`
	Exclusions     []Exclusion `json:"exclusions"`
	// Reinstall sind die Paket-IDs, für die nach einem gescheiterten
	// Upgrade automatisch Uninstall-Install läuft (E13, ab M7). omitempty:
	// Ohne Freigaben bleibt die Policy byte-gleich zu 0.6.0.
	Reinstall []string `json:"reinstall,omitempty"`
	// DefenderHours ist der Abstand in Stunden, in dem der Agent die
	// Defender-Definitionen von sich aus aktualisiert (1 bis
	// MaxDefenderHours). 0 heißt Standard nach E20: regelmäßig prüfen und nur
	// Definitionen älter als 24 Stunden aktualisieren. omitempty: Ohne Wert
	// bleibt die Policy byte-gleich; Agents vor MinAgentDefenderHours
	// bekommen das Feld nie, weil sie die Policy sonst als fremd ablehnen.
	DefenderHours int `json:"defender_hours,omitempty"`
	// Tray schaltet das Symbol im Infobereich ein (E41): leer ist aus,
	// sonst TrayBasic oder TrayDetails. omitempty und MinAgentTray wie bei
	// DefenderHours.
	Tray string `json:"tray,omitempty"`
}

// Werte von Policy.Tray und erste Agent-Version, die sie kennt.
const (
	TrayOff      = ""        // kein Symbol (ab Werk)
	TrayBasic    = "basic"   // Alltagssicht
	TrayDetails  = "details" // dazu technische Einzelheiten, für jeden Nutzer des PCs sichtbar
	MinAgentTray = "0.10.3"
)

// ValidTray meldet, ob t ein bekannter Wert für das Symbol ist.
func ValidTray(t string) bool { return t == TrayOff || t == TrayBasic || t == TrayDetails }

// Grenzen und erste Agent-Version für DefenderHours.
const (
	MaxDefenderHours      = 24
	MinAgentDefenderHours = "0.9.1"
)

// MaxReinstall begrenzt die Freigaben für Uninstall-Install.
const MaxReinstall = 500

// ReinstallAllowed meldet, ob für id automatisch Uninstall-Install laufen
// darf. Groß- und Kleinschreibung zählt nicht, wie bei winget.
func (p Policy) ReinstallAllowed(id string) bool {
	for _, r := range p.Reinstall {
		if strings.EqualFold(r, id) {
			return true
		}
	}
	return false
}

// DefaultPolicy gilt, solange nichts eingestellt ist: kein Wartungsfenster,
// also nur „Jetzt ausführen“.
func DefaultPolicy() Policy {
	p := Policy{Windows: []Window{}, Parts: []Part{PartWinget, PartWU, PartReboot}, CatchUpMinutes: DefaultCatchUp,
		DeferWhenUser: true, MaxDeferrals: DefaultMaxDeferral, Reboot: DefaultRebootRule, Exclusions: []Exclusion{}}
	p.Version = p.Hash()
	return p
}

// ValidRebootRule meldet, ob r eine bekannte Neustart-Regel ist.
func ValidRebootRule(r string) bool {
	return r == RebootWhenNoUser || r == RebootAlwaysWarn || r == RebootNever
}

// Validate prüft ein Fenster.
func (w Window) Validate() error {
	if len(w.Days) == 0 || len(w.Days) > 7 {
		return errors.New("days: 1 bis 7 Tage")
	}
	seen := map[int]bool{}
	for _, d := range w.Days {
		if d < 0 || d > 6 || seen[d] {
			return fmt.Errorf("days: %d ungültig oder doppelt", d)
		}
		seen[d] = true
	}
	if !reClock.MatchString(w.Start) {
		return fmt.Errorf("start: %q ist keine Uhrzeit HH:MM", truncate(w.Start))
	}
	if w.Minutes < MinWindowMinutes || w.Minutes > MaxWindowMinutes {
		return fmt.Errorf("minutes: %d außerhalb %d..%d", w.Minutes, MinWindowMinutes, MaxWindowMinutes)
	}
	return nil
}

// StartClock liefert Stunde und Minute des Fensterbeginns.
func (w Window) StartClock() (int, int) {
	var h, m int
	fmt.Sscanf(w.Start, "%d:%d", &h, &m)
	return h, m
}

// ValidateExclusion prüft eine Ausnahme.
func ValidateExclusion(e Exclusion) error {
	switch e.Kind {
	case ExclusionPackage:
		if !ValidPackageID(e.Target) {
			return fmt.Errorf("target: %q ist keine Paket-ID", truncate(e.Target))
		}
	case ExclusionKB:
		if !ValidKB(e.Target) {
			return fmt.Errorf("target: %q ist keine KB-Nummer", truncate(e.Target))
		}
	case ExclusionUpdate:
		if !ValidUpdateID(e.Target) {
			return fmt.Errorf("target: %q ist keine UpdateID", truncate(e.Target))
		}
	default:
		return fmt.Errorf("kind: %q unbekannt", truncate(e.Kind))
	}
	if e.Source != SourceGlobal && e.Source != SourceGroup && e.Source != SourcePC {
		return fmt.Errorf("source: %q unbekannt", truncate(e.Source))
	}
	if !utf8.ValidString(e.Reason) || utf8.RuneCountInString(e.Reason) > maxReason || !printable(e.Reason) {
		return errors.New("reason: zu lang, kein UTF-8 oder Steuerzeichen")
	}
	return nil
}

// Validate prüft Form und Grenzen. Der Agent prüft jede empfangene Policy
// selbst und behält bei einem Fehler die alte.
func (p Policy) Validate() error {
	if len(p.Windows) > MaxWindows {
		return fmt.Errorf("windows: mehr als %d", MaxWindows)
	}
	for i, w := range p.Windows {
		if err := w.Validate(); err != nil {
			return fmt.Errorf("windows[%d]: %w", i, err)
		}
	}
	if len(p.Parts) == 0 {
		return errors.New("parts: leer")
	}
	if err := (RunNowParams{Parts: p.Parts}).validate(); err != nil {
		return err
	}
	if p.CatchUpMinutes < 0 || p.CatchUpMinutes > 240 {
		return errors.New("catch_up_minutes: außerhalb 0..240")
	}
	if p.MaxDeferrals < 0 || p.MaxDeferrals > 10 {
		return errors.New("max_deferrals: außerhalb 0..10")
	}
	if !ValidRebootRule(p.Reboot) {
		return fmt.Errorf("reboot: %q unbekannt", truncate(p.Reboot))
	}
	if len(p.Exclusions) > MaxExclusions {
		return fmt.Errorf("exclusions: mehr als %d", MaxExclusions)
	}
	for i, e := range p.Exclusions {
		if err := ValidateExclusion(e); err != nil {
			return fmt.Errorf("exclusions[%d]: %w", i, err)
		}
	}
	if p.DefenderHours < 0 || p.DefenderHours > MaxDefenderHours {
		return fmt.Errorf("defender_hours: außerhalb 0..%d", MaxDefenderHours)
	}
	if !ValidTray(p.Tray) {
		return fmt.Errorf("tray: %q unbekannt", truncate(p.Tray))
	}
	if len(p.Reinstall) > MaxReinstall {
		return fmt.Errorf("reinstall: mehr als %d", MaxReinstall)
	}
	seenR := map[string]bool{}
	for _, id := range p.Reinstall {
		if !ValidPackageID(id) {
			return fmt.Errorf("reinstall: %q ist keine Paket-ID", truncate(id))
		}
		if seenR[strings.ToLower(id)] {
			return fmt.Errorf("reinstall: %s doppelt", id)
		}
		seenR[strings.ToLower(id)] = true
	}
	if p.Version != p.Hash() {
		return errors.New("version passt nicht zum Inhalt")
	}
	return nil
}

// Hash ist die Version der Policy: SHA-256 über den Inhalt ohne Version,
// gekürzt. Gleicher Inhalt ergibt dieselbe Version.
func (p Policy) Hash() string {
	p.Version = ""
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

// Excluded meldet, ob kind/target zur Zeit now ausgenommen ist. Abgelaufene
// Ausnahmen zählen nicht. Paket-IDs vergleicht winget ohne Rücksicht auf
// Groß- und Kleinschreibung, deshalb hier ebenso.
func (p Policy) Excluded(kind, target string, now time.Time) (bool, Exclusion) {
	for _, e := range p.Exclusions {
		if e.Kind != kind || !strings.EqualFold(e.Target, target) {
			continue
		}
		if !e.Until.IsZero() && !now.Before(e.Until) {
			continue
		}
		return true, e
	}
	return false, Exclusion{}
}

// ExcludedKBs liefert die zur Zeit now ausgenommenen KB-Nummern.
func (p Policy) ExcludedKBs(now time.Time) []string {
	var out []string
	for _, e := range p.Exclusions {
		if e.Kind == ExclusionKB && (e.Until.IsZero() || now.Before(e.Until)) && !slices.Contains(out, e.Target) {
			out = append(out, e.Target)
		}
	}
	return out
}

// Describe beschreibt eine Ausnahme für Ergebnis und Log.
func (e Exclusion) Describe() string {
	s := map[string]string{SourceGlobal: "global", SourceGroup: "Gruppe", SourcePC: "PC"}[e.Source]
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	if !e.Until.IsZero() {
		s += ", bis " + e.Until.Format("2006-01-02")
	}
	return s
}
