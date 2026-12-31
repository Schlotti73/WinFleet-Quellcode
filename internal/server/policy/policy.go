// Package policy löst Einstellungen und Ausnahmen für einen PC auf: PC vor
// Gruppe vor global, abgelaufene Ausnahmen zählen nicht (E16, Skill
// winfleet-server). Das Ergebnis geht als protocol.Policy an den Agent und mit
// Herkunft jedes Werts an das Webinterface.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Schlüssel der Einstellungen.
const (
	KeyWindows      = "windows"
	KeyParts        = "parts"
	KeyCatchUp      = "catch_up_minutes"
	KeyDefer        = "defer_when_user"
	KeyMaxDeferrals = "max_deferrals"
	KeyReboot       = "reboot"
	KeyDefender     = "defender_hours"
	KeyTray         = "tray"
)

// Keys sind alle Schlüssel in der Reihenfolge der Oberfläche.
var Keys = []string{KeyWindows, KeyParts, KeyCatchUp, KeyDefer, KeyMaxDeferrals, KeyReboot, KeyDefender, KeyTray}

// ValidateValue prüft einen Wert, bevor er gespeichert wird.
func ValidateValue(key string, raw json.RawMessage) error {
	dec := func(v any) error {
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		return nil
	}
	p := protocol.DefaultPolicy()
	switch key {
	case KeyWindows:
		if err := dec(&p.Windows); err != nil {
			return err
		}
		if p.Windows == nil {
			return errors.New("windows: Liste fehlt")
		}
	case KeyParts:
		if err := dec(&p.Parts); err != nil {
			return err
		}
	case KeyCatchUp:
		if err := dec(&p.CatchUpMinutes); err != nil {
			return err
		}
	case KeyDefer:
		if err := dec(&p.DeferWhenUser); err != nil {
			return err
		}
	case KeyMaxDeferrals:
		if err := dec(&p.MaxDeferrals); err != nil {
			return err
		}
	case KeyReboot:
		if err := dec(&p.Reboot); err != nil {
			return err
		}
	case KeyDefender:
		if err := dec(&p.DefenderHours); err != nil {
			return err
		}
	case KeyTray:
		if err := dec(&p.Tray); err != nil {
			return err
		}
	default:
		return fmt.Errorf("Schlüssel %q unbekannt", key)
	}
	p.Version = p.Hash()
	return p.Validate()
}

// Origin sagt, woher ein Wert stammt.
type Origin struct {
	Scope string // global, group, pc oder "" für den Standard
	Name  string // Gruppenname bei group
}

// Label ist die Herkunft für die Oberfläche.
func (o Origin) Label() string {
	switch o.Scope {
	case store.ScopeGlobal:
		return "global"
	case store.ScopeGroup:
		return "Gruppe " + o.Name
	case store.ScopePC:
		return "PC"
	}
	return "Standard"
}

// ExclusionView ist eine Regel mit ihrer Wirkung auf den PC.
type ExclusionView struct {
	Rule     store.ExclusionRule
	Origin   Origin
	Active   bool   // gilt für diesen PC
	Shadowed string // warum nicht: "abgelaufen" oder "überschrieben von …"
}

// Effective ist die aufgelöste Einstellung eines PCs.
type Effective struct {
	Policy     protocol.Policy
	Origins    map[string]Origin
	Exclusions []ExclusionView // alle Regeln, die den PC betreffen
	// Withheld sind eingestellte Schlüssel, die der Agent des PCs noch nicht
	// kennt und deshalb nicht bekommt, mit der ersten Version, die sie kennt.
	Withheld map[string]string
}

// Target beschreibt den PC für die Auflösung.
type Target struct {
	AgentID   string
	GroupID   int64 // 0: keine Gruppe
	GroupName string
}

var scopeRank = map[string]int{store.ScopeGlobal: 1, store.ScopeGroup: 2, store.ScopePC: 3}

func (t Target) applies(scope, id string) bool {
	switch scope {
	case store.ScopeGlobal:
		return true
	case store.ScopeGroup:
		return t.GroupID != 0 && id == strconv.FormatInt(t.GroupID, 10)
	case store.ScopePC:
		return id == t.AgentID
	}
	return false
}

func (t Target) origin(scope string) Origin {
	o := Origin{Scope: scope}
	if scope == store.ScopeGroup {
		o.Name = t.GroupName
	}
	return o
}

// Resolve löst Einstellungen und Ausnahmen für den PC auf. Kaputte
// gespeicherte Werte werden übergangen, damit ein Fehler nicht alle PCs
// lahmlegt; die Oberfläche prüft vor dem Speichern.
func Resolve(t Target, settings []store.Setting, rules []store.ExclusionRule, now time.Time) Effective {
	e := Effective{Policy: protocol.DefaultPolicy(), Origins: map[string]Origin{}}
	for _, k := range Keys {
		e.Origins[k] = Origin{}
	}
	best := map[string]int{}
	for _, st := range settings {
		if !t.applies(st.Scope, st.ScopeID) || scopeRank[st.Scope] <= best[st.Key] {
			continue
		}
		if ValidateValue(st.Key, st.Value) != nil {
			continue
		}
		p := &e.Policy
		var err error
		switch st.Key {
		case KeyWindows:
			err = json.Unmarshal(st.Value, &p.Windows)
		case KeyParts:
			err = json.Unmarshal(st.Value, &p.Parts)
		case KeyCatchUp:
			err = json.Unmarshal(st.Value, &p.CatchUpMinutes)
		case KeyDefer:
			err = json.Unmarshal(st.Value, &p.DeferWhenUser)
		case KeyMaxDeferrals:
			err = json.Unmarshal(st.Value, &p.MaxDeferrals)
		case KeyReboot:
			err = json.Unmarshal(st.Value, &p.Reboot)
		case KeyDefender:
			err = json.Unmarshal(st.Value, &p.DefenderHours)
		case KeyTray:
			err = json.Unmarshal(st.Value, &p.Tray)
		default:
			continue
		}
		if err != nil {
			continue
		}
		best[st.Key] = scopeRank[st.Scope]
		e.Origins[st.Key] = t.origin(st.Scope)
	}

	// Ausnahmen je Ziel: die spezifischste gültige Regel gewinnt, im selben
	// Bereich die neueste.
	type key struct{ kind, target string }
	winner := map[key]store.ExclusionRule{}
	for _, r := range rules {
		if !t.applies(r.Scope, r.ScopeID) || (!r.Until.IsZero() && !now.Before(r.Until)) {
			continue
		}
		k := key{r.Kind, strings.ToLower(r.Target)}
		w, ok := winner[k]
		if !ok || scopeRank[r.Scope] > scopeRank[w.Scope] || (scopeRank[r.Scope] == scopeRank[w.Scope] && r.ID > w.ID) {
			winner[k] = r
		}
	}
	for _, r := range rules {
		if !t.applies(r.Scope, r.ScopeID) {
			continue
		}
		v := ExclusionView{Rule: r, Origin: t.origin(r.Scope)}
		w := winner[key{r.Kind, strings.ToLower(r.Target)}]
		switch {
		case !r.Until.IsZero() && !now.Before(r.Until):
			v.Shadowed = "abgelaufen"
		case w.ID != r.ID:
			v.Shadowed = "überschrieben von " + t.origin(w.Scope).Label()
		default:
			v.Active = true
		}
		e.Exclusions = append(e.Exclusions, v)
	}
	keys := make([]key, 0, len(winner))
	for k := range winner {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(a.kind+a.target, b.kind+b.target) })
	for _, k := range keys {
		r := winner[k]
		if r.Action != "exclude" {
			continue
		}
		x := protocol.Exclusion{Kind: r.Kind, Target: r.Target, Reason: r.Reason, Until: r.Until, Source: map[string]string{
			store.ScopeGlobal: protocol.SourceGlobal, store.ScopeGroup: protocol.SourceGroup, store.ScopePC: protocol.SourcePC}[r.Scope]}
		if protocol.ValidateExclusion(x) != nil || len(e.Policy.Exclusions) >= protocol.MaxExclusions {
			continue
		}
		e.Policy.Exclusions = append(e.Policy.Exclusions, x)
	}
	e.Policy.Version = e.Policy.Hash()
	return e
}

// Data sind Einstellungen, Regeln und Gruppen, einmal geladen für viele PCs.
type Data struct {
	Settings []store.Setting
	Rules    []store.ExclusionRule
	Groups   map[int64]string
	// Reinstall sind die Pakete mit Freigabe für automatisches
	// Uninstall-Install (E13, M7). Sie gelten für alle PCs.
	Reinstall []string
	// Für die Sicherungs-Policy (I5): bestätigte Markierungen je PC (unter
	// "" die des Servers, für alle PCs), Volumes von Repository und zweiter
	// Kopie, öffentlicher Schlüssel für die Guardian-Zertifikate (I24).
	BackupMarkers map[string][]protocol.Marker
	RepoVolumes   []string
	GuardianKey   string
}

// Load liest alles, was Resolve braucht.
func Load(ctx context.Context, st *store.Store) (Data, error) {
	var d Data
	var err error
	if d.Settings, err = st.Settings(ctx); err != nil {
		return d, err
	}
	if d.Rules, err = st.ExclusionRules(ctx); err != nil {
		return d, err
	}
	if d.Reinstall, err = st.ReinstallAutoIDs(ctx); err != nil {
		return d, err
	}
	if d.BackupMarkers, err = st.ConfirmedBackupMarkers(ctx); err != nil {
		return d, err
	}
	if d.RepoVolumes, err = st.ServerBackupVolumes(ctx); err != nil {
		return d, err
	}
	if d.GuardianKey, err = st.ServerGuardianKey(ctx); err != nil {
		return d, err
	}
	groups, err := st.ListGroups(ctx)
	if err != nil {
		return d, err
	}
	d.Groups = map[int64]string{}
	for _, g := range groups {
		d.Groups[g.ID] = g.Name
	}
	return d, nil
}

// For löst die Policy für einen PC auf.
func (d Data) For(a store.Agent, now time.Time) Effective {
	e := Resolve(Target{AgentID: a.ID, GroupID: a.GroupID, GroupName: d.Groups[a.GroupID]}, d.Settings, d.Rules, now)
	return e.WithReinstall(d.Reinstall).ForVersion(a.AgentVersion)
}

// ForVersion nimmt Felder heraus, die ein Agent der Version v noch nicht
// kennt. Er prüft die Version der Policy als Hash über das, was er lesen
// kann, und würde eine Policy mit fremdem Feld ganz ablehnen; dann kämen
// auch Ausnahmen und Fenster nicht mehr an.
func (e Effective) ForVersion(v string) Effective {
	withheld := map[string]string{}
	if e.Policy.DefenderHours != 0 && release.Compare(v, protocol.MinAgentDefenderHours) < 0 {
		e.Policy.DefenderHours = 0
		withheld[KeyDefender] = protocol.MinAgentDefenderHours
	}
	if e.Policy.Tray != protocol.TrayOff && release.Compare(v, protocol.MinAgentTray) < 0 {
		e.Policy.Tray = protocol.TrayOff
		withheld[KeyTray] = protocol.MinAgentTray
	}
	if release.Compare(v, protocol.MinAgentUpdateChoice) < 0 {
		// Ausnahmen nach UpdateID: Ältere Agents melden diese Kennung nicht
		// und installieren Treiber und Optionales nie, ihnen fehlt also nichts.
		all := e.Policy.Exclusions
		e.Policy.Exclusions = slices.DeleteFunc(slices.Clone(all), func(x protocol.Exclusion) bool { return x.Kind == protocol.ExclusionUpdate })
		if len(e.Policy.Exclusions) != len(all) {
			e.Policy.Version = e.Policy.Hash()
		}
	}
	if len(withheld) > 0 {
		e.Policy.Version = e.Policy.Hash()
		e.Withheld = withheld
	}
	return e
}

// WithReinstall setzt die Freigaben für Uninstall-Install. Ohne Freigaben
// bleibt die Policy unverändert, auch ihre Version.
func (e Effective) WithReinstall(ids []string) Effective {
	if len(ids) == 0 {
		return e
	}
	e.Policy.Reinstall = append([]string(nil), ids...)
	e.Policy.Version = e.Policy.Hash()
	return e
}

// ForAgent lädt und löst für einen PC auf.
func ForAgent(ctx context.Context, st *store.Store, agentID string, now time.Time) (Effective, error) {
	a, err := st.GetAgent(ctx, agentID)
	if err != nil {
		return Effective{}, err
	}
	d, err := Load(ctx, st)
	if err != nil {
		return Effective{}, err
	}
	return d.For(a, now), nil
}
