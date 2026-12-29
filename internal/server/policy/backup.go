package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup/retention"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Schlüssel der Sicherungs-Policy (I5). Sie stehen in derselben Tabelle wie
// die übrigen Einstellungen, mit denselben Bereichen global, Gruppe und PC.
const (
	KeyBackupEnabled    = "backup_enabled"
	KeyBackupWindows    = "backup_windows"
	KeyBackupCatchUp    = "backup_catch_up_minutes"
	KeyBackupSystemDirs = "backup_system_dirs"
	KeyBackupRules      = "backup_rules"
	KeyBackupBandwidth  = "backup_bandwidth_kbps"
	KeyBackupHyperV     = "backup_hyperv"
	KeyBackupMetered    = "backup_metered"
	KeyBackupFullRead   = "backup_full_read_days"
	// KeyBackupDefender: den Agent bei jeder Sicherung bei Defender ausnehmen
	// statt nur bei der ersten (E37).
	KeyBackupDefender = "backup_defender_always"
	// KeyBackupOverdue bleibt beim Server: Nach so vielen Tagen ohne
	// gültigen Stand meldet er „Sicherung überfällig“ (I15).
	KeyBackupOverdue = "backup_overdue_days"
	// Aufbewahrung (S10), ebenfalls nur beim Server: Tagesstände und
	// Monatsstände je PC.
	KeyBackupKeepDays   = "backup_retention_days"
	KeyBackupKeepMonths = "backup_retention_months"
)

// Grenzen für „Sicherung überfällig“, Vorgabe 3 Tage (I15).
const (
	DefaultOverdueDays = 3
	MaxOverdueDays     = 90
)

// BackupKeys sind alle Schlüssel der Sicherung in der Reihenfolge der
// Oberfläche.
var BackupKeys = []string{KeyBackupEnabled, KeyBackupWindows, KeyBackupCatchUp, KeyBackupSystemDirs, KeyBackupRules,
	KeyBackupBandwidth, KeyBackupHyperV, KeyBackupMetered, KeyBackupFullRead, KeyBackupDefender, KeyBackupOverdue, KeyBackupKeepDays, KeyBackupKeepMonths}

// IsBackupKey meldet, ob key eine Einstellung der Sicherung ist.
func IsBackupKey(key string) bool {
	for _, k := range BackupKeys {
		if k == key {
			return true
		}
	}
	return false
}

// ValidateBackupValue prüft einen Wert, bevor er gespeichert wird.
func ValidateBackupValue(key string, raw json.RawMessage) error {
	e := BackupEffective{Policy: protocol.DefaultBackupPolicy(), OverdueDays: DefaultOverdueDays, Retention: retention.Default}
	if err := applyBackup(&e, key, raw); err != nil {
		return err
	}
	if e.OverdueDays < 1 || e.OverdueDays > MaxOverdueDays {
		return fmt.Errorf("%s: 1 bis %d Tage", KeyBackupOverdue, MaxOverdueDays)
	}
	if err := e.Retention.Validate(); err != nil {
		return fmt.Errorf("Aufbewahrung: %w", err)
	}
	p := e.Policy
	p.Version = p.Hash()
	return p.Validate()
}

// applyBackup setzt einen Wert. Regeln ersetzen hier die Liste; Resolve
// vereinigt sie über die Bereiche.
func applyBackup(e *BackupEffective, key string, raw json.RawMessage) error {
	p := &e.Policy
	dec := func(v any) error {
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		return nil
	}
	switch key {
	case KeyBackupEnabled:
		return dec(&e.Enabled)
	case KeyBackupWindows:
		if err := dec(&p.Windows); err != nil {
			return err
		}
		if p.Windows == nil {
			return errors.New("backup_windows: Liste fehlt")
		}
	case KeyBackupCatchUp:
		return dec(&p.CatchUpMinutes)
	case KeyBackupSystemDirs:
		return dec(&p.SystemDirs)
	case KeyBackupRules:
		if err := dec(&p.Rules); err != nil {
			return err
		}
		if p.Rules == nil {
			return errors.New("backup_rules: Liste fehlt")
		}
	case KeyBackupBandwidth:
		return dec(&p.BandwidthKBps)
	case KeyBackupHyperV:
		return dec(&p.HyperV)
	case KeyBackupMetered:
		return dec(&p.Metered)
	case KeyBackupFullRead:
		return dec(&p.FullReadDays)
	case KeyBackupDefender:
		var always bool
		if err := dec(&always); err != nil {
			return err
		}
		p.DefenderExclusion = protocol.DefenderFirst
		if always {
			p.DefenderExclusion = protocol.DefenderAlways
		}
	case KeyBackupOverdue:
		return dec(&e.OverdueDays)
	case KeyBackupKeepDays:
		return dec(&e.Retention.Daily)
	case KeyBackupKeepMonths:
		return dec(&e.Retention.Monthly)
	default:
		return fmt.Errorf("Schlüssel %q unbekannt", key)
	}
	return nil
}

// BackupEffective ist die aufgelöste Sicherung eines PCs.
type BackupEffective struct {
	// Enabled: Für den PC ist die Sicherung eingeschaltet.
	Enabled bool
	// OverdueDays: so viele Tage ohne gültigen Stand bis „Sicherung
	// überfällig“ (I15). Nur beim Server, nicht in der Policy des Agents.
	OverdueDays int
	// Retention ist die Regel der Aufbewahrung (S10), nur beim Server.
	Retention retention.Rule
	// TooOld: eingeschaltet, aber der Agent ist älter als
	// protocol.MinAgentBackup („Agent zu alt“, I5). Dann gilt Active nicht.
	TooOld bool
	Policy protocol.BackupPolicy
	// Origins nennt für jeden Schlüssel außer Regeln die Herkunft.
	Origins map[string]Origin
	// Rules sind alle Regeln mit Herkunft, in der Reihenfolge der Policy.
	Rules []BackupRuleView
}

// BackupRuleView ist eine Regel mit ihrer Herkunft.
type BackupRuleView struct {
	Rule   string
	Origin Origin
}

// Active meldet, ob der Agent die Sicherungs-Policy bekommt und der Server
// Sicherungen von ihm annimmt.
func (b BackupEffective) Active() bool { return b.Enabled && !b.TooOld }

// Version ist die Version, die der Server dem Agent nennt: leer, solange
// die Sicherung für ihn nicht aktiv ist.
func (b BackupEffective) Version() string {
	if !b.Active() {
		return ""
	}
	return b.Policy.Version
}

// BackupExtra sind Teile der Sicherungs-Policy, die nicht aus den
// Einstellungen kommen: bestätigte Markierungen des PCs, Volumes von
// Repository und zweiter Kopie, Schlüssel für die Guardian-Zertifikate.
type BackupExtra struct {
	Markers     []protocol.Marker
	RepoVolumes []string
	GuardianKey string
}

// ResolveBackup löst die Sicherung für den PC auf. Einzelwerte gelten wie
// bei der übrigen Policy (PC vor Gruppe vor global). Regeln nehmen nur aus,
// deshalb gelten die aller Bereiche zusammen: global, dann Gruppe, dann PC,
// doppelte nur einmal. Kaputte gespeicherte Werte werden übergangen.
func ResolveBackup(t Target, settings []store.Setting, extra BackupExtra) BackupEffective {
	e := BackupEffective{Policy: protocol.DefaultBackupPolicy(), OverdueDays: DefaultOverdueDays, Retention: retention.Default, Origins: map[string]Origin{}}
	for _, k := range BackupKeys {
		if k != KeyBackupRules {
			e.Origins[k] = Origin{}
		}
	}
	e.Policy.DefenderExclusion = protocol.DefenderFirst
	best := map[string]int{}
	ruleSets := map[int][]string{}
	for _, st := range settings {
		if !IsBackupKey(st.Key) || !t.applies(st.Scope, st.ScopeID) || ValidateBackupValue(st.Key, st.Value) != nil {
			continue
		}
		rank := scopeRank[st.Scope]
		if st.Key == KeyBackupRules {
			var rules []string
			if json.Unmarshal(st.Value, &rules) == nil {
				ruleSets[rank] = rules
			}
			continue
		}
		if rank <= best[st.Key] {
			continue
		}
		if applyBackup(&e, st.Key, st.Value) != nil {
			continue
		}
		best[st.Key] = rank
		e.Origins[st.Key] = t.origin(st.Scope)
	}
	seen := map[string]bool{}
	for _, scope := range []string{store.ScopeGlobal, store.ScopeGroup, store.ScopePC} {
		for _, r := range ruleSets[scopeRank[scope]] {
			k := strings.ToLower(r)
			if seen[k] || len(e.Policy.Rules) >= protocol.MaxBackupRules {
				continue
			}
			seen[k] = true
			e.Policy.Rules = append(e.Policy.Rules, r)
			e.Rules = append(e.Rules, BackupRuleView{Rule: r, Origin: t.origin(scope)})
		}
	}
	e.Policy.Markers = append([]protocol.Marker{}, extra.Markers...)
	e.Policy.RepoVolumes = append([]string{}, extra.RepoVolumes...)
	e.Policy.GuardianKey = extra.GuardianKey
	e.Policy.Version = e.Policy.Hash()
	if err := e.Policy.Validate(); err != nil {
		// Nur aus kaputten Zusatzdaten möglich: lieber nicht sichern als
		// eine Policy schicken, die der Agent ablehnt.
		e.Enabled = false
	}
	return e
}

// BackupFor löst die Sicherung für einen PC auf und prüft die Version
// seines Agents.
func (d Data) BackupFor(a store.Agent) BackupEffective {
	extra := BackupExtra{Markers: mergeMarkers(d.BackupMarkers[""], d.BackupMarkers[a.ID]), RepoVolumes: d.RepoVolumes, GuardianKey: d.GuardianKey}
	e := ResolveBackup(Target{AgentID: a.ID, GroupID: a.GroupID, GroupName: d.Groups[a.GroupID]}, d.Settings, extra)
	if e.Enabled && (a.AgentVersion == "" || release.Compare(a.AgentVersion, protocol.MinAgentBackup) < 0) {
		e.TooOld = true
	}
	if a.AgentVersion == "" || release.Compare(a.AgentVersion, protocol.MinAgentDefenderExclusion) < 0 {
		// Ältere Agents lehnen eine Policy mit fremdem Feld ganz ab.
		e.Policy.DefenderExclusion = ""
		e.Policy.Version = e.Policy.Hash()
	}
	return e
}

// BackupForAgent lädt und löst die Sicherung für einen PC auf.
func BackupForAgent(ctx context.Context, st *store.Store, agentID string) (BackupEffective, error) {
	a, err := st.GetAgent(ctx, agentID)
	if err != nil {
		return BackupEffective{}, err
	}
	d, err := Load(ctx, st)
	if err != nil {
		return BackupEffective{}, err
	}
	return d.BackupFor(a), nil
}

// mergeMarkers legt die Markierungen des Servers vor die des PCs, ohne
// doppelte (Pfad ohne Rücksicht auf Groß- und Kleinschreibung) und
// höchstens MaxBackupMarkers; die des Servers gehen vor.
func mergeMarkers(server, pc []protocol.Marker) []protocol.Marker {
	var out []protocol.Marker
	seen := map[protocol.Marker]bool{}
	for _, m := range append(slices.Clone(server), pc...) {
		k := protocol.Marker{Volume: m.Volume, Path: strings.ToLower(m.Path), SHA256: m.SHA256}
		if seen[k] || len(out) >= protocol.MaxBackupMarkers {
			continue
		}
		seen[k] = true
		out = append(out, m)
	}
	return out
}
