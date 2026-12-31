package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func TestResolveSettings(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	tgt := Target{AgentID: "pc1", GroupID: 7, GroupName: "Empfang"}
	win := []protocol.Window{{Days: []int{2}, Start: "19:00", Minutes: 240}}
	settings := []store.Setting{
		{Scope: store.ScopeGlobal, Key: KeyReboot, Value: raw("never")},
		{Scope: store.ScopeGlobal, Key: KeyWindows, Value: raw([]protocol.Window{{Days: []int{0}, Start: "03:00", Minutes: 60}})},
		{Scope: store.ScopeGroup, ScopeID: "7", Key: KeyWindows, Value: raw(win)},
		{Scope: store.ScopeGroup, ScopeID: "8", Key: KeyReboot, Value: raw("always_with_warning")}, // andere Gruppe
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyMaxDeferrals, Value: raw(1)},
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyCatchUp, Value: raw(9999)}, // kaputt: wird übergangen
	}
	e := Resolve(tgt, settings, nil, now)
	p := e.Policy
	if p.Reboot != "never" || e.Origins[KeyReboot].Label() != "global" {
		t.Errorf("Neustart: %s %+v", p.Reboot, e.Origins[KeyReboot])
	}
	if len(p.Windows) != 1 || p.Windows[0].Start != "19:00" || e.Origins[KeyWindows].Label() != "Gruppe Empfang" {
		t.Errorf("Fenster: %+v %+v", p.Windows, e.Origins[KeyWindows])
	}
	if p.MaxDeferrals != 1 || e.Origins[KeyMaxDeferrals].Label() != "PC" {
		t.Errorf("Verschieben: %d", p.MaxDeferrals)
	}
	if p.CatchUpMinutes != protocol.DefaultCatchUp || e.Origins[KeyCatchUp].Label() != "Standard" {
		t.Errorf("kaputter Wert nicht übergangen: %d", p.CatchUpMinutes)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Ohne Gruppe gilt das globale Fenster.
	e = Resolve(Target{AgentID: "pc2"}, settings, nil, now)
	if e.Policy.Windows[0].Start != "03:00" {
		t.Errorf("ohne Gruppe: %+v", e.Policy.Windows)
	}
}

func TestResolveExclusions(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	tgt := Target{AgentID: "pc1", GroupID: 7, GroupName: "Empfang"}
	rules := []store.ExclusionRule{
		{ID: 1, Scope: store.ScopeGlobal, Kind: "package", Target: "Mozilla.Firefox", Action: "exclude", Reason: "ESR"},
		{ID: 2, Scope: store.ScopePC, ScopeID: "pc1", Kind: "package", Target: "mozilla.firefox", Action: "allow"},
		{ID: 3, Scope: store.ScopeGroup, ScopeID: "7", Kind: "kb", Target: "KB5070001", Action: "exclude", Until: now.Add(24 * time.Hour)},
		{ID: 4, Scope: store.ScopePC, ScopeID: "pc1", Kind: "package", Target: "Adobe.Acrobat.Reader.64-bit", Action: "exclude", Until: now.Add(-time.Hour)},
		{ID: 5, Scope: store.ScopeGlobal, Kind: "package", Target: "Adobe.Acrobat.Reader.64-bit", Action: "exclude"},
		{ID: 6, Scope: store.ScopeGroup, ScopeID: "9", Kind: "package", Target: "Git.Git", Action: "exclude"}, // andere Gruppe
	}
	e := Resolve(tgt, nil, rules, now)
	got := map[string]protocol.Exclusion{}
	for _, x := range e.Policy.Exclusions {
		got[x.Target] = x
	}
	if _, ok := got["Mozilla.Firefox"]; ok {
		t.Error("PC-Freigabe hebt globale Ausnahme nicht auf")
	}
	if x, ok := got["KB5070001"]; !ok || x.Source != protocol.SourceGroup || !x.Until.Equal(now.Add(24*time.Hour)) {
		t.Errorf("KB: %+v", x)
	}
	if x, ok := got["Adobe.Acrobat.Reader.64-bit"]; !ok || x.Source != protocol.SourceGlobal {
		t.Errorf("abgelaufene PC-Regel verdeckt die globale: %+v", x)
	}
	if _, ok := got["Git.Git"]; ok {
		t.Error("Regel einer fremden Gruppe gilt")
	}
	if len(e.Exclusions) != 5 {
		t.Errorf("%d Regeln für den PC", len(e.Exclusions))
	}
	for _, v := range e.Exclusions {
		switch v.Rule.ID {
		case 1:
			if v.Active || v.Shadowed != "überschrieben von PC" {
				t.Errorf("Regel 1: %+v", v)
			}
		case 4:
			if v.Shadowed != "abgelaufen" {
				t.Errorf("Regel 4: %+v", v)
			}
		}
	}
	if err := e.Policy.Validate(); err != nil {
		t.Fatal(err)
	}
	// Ein Tag später fällt die KB-Ausnahme weg, die Version ändert sich.
	later := Resolve(tgt, nil, rules, now.Add(25*time.Hour))
	if later.Policy.Version == e.Policy.Version || len(later.Policy.Exclusions) != 1 {
		t.Errorf("nach Ablauf: %+v", later.Policy.Exclusions)
	}
}

func TestValidateValue(t *testing.T) {
	good := map[string]any{KeyWindows: []protocol.Window{}, KeyParts: []string{"winget", "wu"}, KeyCatchUp: 30,
		KeyDefer: false, KeyMaxDeferrals: 0, KeyReboot: "always_with_warning"}
	for k, v := range good {
		if err := ValidateValue(k, raw(v)); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	bad := map[string]any{KeyWindows: nil, KeyParts: []string{}, KeyCatchUp: -1, KeyDefer: "ja", KeyReboot: "jetzt", "unbekannt": 1}
	for k, v := range bad {
		if err := ValidateValue(k, raw(v)); err == nil {
			t.Errorf("%s=%v angenommen", k, v)
		}
	}
}

func TestWithReinstall(t *testing.T) {
	e := Resolve(Target{AgentID: "a"}, nil, nil, time.Now())
	base := e.Policy.Version
	if got := e.WithReinstall(nil).Policy; got.Version != base || got.Reinstall != nil {
		t.Errorf("ohne Freigaben verändert: %+v", got)
	}
	got := e.WithReinstall([]string{"Igor.Seven"}).Policy
	if got.Version == base || got.Validate() != nil || !got.ReinstallAllowed("igor.seven") || got.ReinstallAllowed("Other") {
		t.Errorf("mit Freigabe: %+v, %v", got, got.Validate())
	}
}

// Der Abstand für Defender geht nur an Agents, die ihn kennen; ältere
// bekommen die Policy ohne das Feld und mit passender Version, sonst lehnten
// sie sie ganz ab.
func TestDefenderHoursForVersion(t *testing.T) {
	settings := []store.Setting{{Scope: store.ScopeGlobal, Key: KeyDefender, Value: raw(4)}}
	e := Resolve(Target{AgentID: "a"}, settings, nil, time.Now())
	if e.Policy.DefenderHours != 4 || e.Origins[KeyDefender].Label() != "global" || e.Policy.Validate() != nil {
		t.Fatalf("aufgelöst: %+v %v", e.Policy, e.Policy.Validate())
	}
	plain := Resolve(Target{AgentID: "a"}, nil, nil, time.Now()).Policy

	old := e.ForVersion("0.9.0")
	if old.Policy.DefenderHours != 0 || old.Policy.Version != plain.Version || old.Withheld[KeyDefender] != protocol.MinAgentDefenderHours ||
		old.Policy.Validate() != nil {
		t.Errorf("alter Agent: %+v %v", old.Policy, old.Withheld)
	}
	for _, v := range []string{protocol.MinAgentDefenderHours, "0.10.0", "1.0.0"} {
		if got := e.ForVersion(v); got.Policy.DefenderHours != 4 || got.Policy.Version != e.Policy.Version || got.Withheld != nil {
			t.Errorf("Agent %s: %+v", v, got.Policy)
		}
	}
	// Ohne Abstand bleibt die Policy für alle Versionen gleich.
	if got := (Effective{Policy: plain}).ForVersion("0.6.0"); got.Policy.Version != plain.Version || got.Withheld != nil {
		t.Errorf("ohne Abstand: %+v", got)
	}
	if ValidateValue(KeyDefender, raw(25)) == nil || ValidateValue(KeyDefender, raw(-1)) == nil || ValidateValue(KeyDefender, raw(24)) != nil {
		t.Error("Grenzen des Abstands")
	}
}

// Das Symbol im Infobereich (E41): ab Werk aus und byte-gleich, „aus“ am PC
// hebt eine globale Einstellung auf, ältere Agents bekommen das Feld nie.
func TestTrayForVersion(t *testing.T) {
	plain := Resolve(Target{AgentID: "a"}, nil, nil, time.Now()).Policy
	if b, _ := json.Marshal(plain); strings.Contains(string(b), "tray") {
		t.Errorf("Feld ohne Einstellung: %s", b)
	}
	global := store.Setting{Scope: store.ScopeGlobal, Key: KeyTray, Value: raw(protocol.TrayDetails)}
	e := Resolve(Target{AgentID: "a"}, []store.Setting{global}, nil, time.Now())
	if e.Policy.Tray != protocol.TrayDetails || e.Origins[KeyTray].Label() != "global" || e.Policy.Validate() != nil {
		t.Fatalf("aufgelöst: %+v %v", e.Policy, e.Policy.Validate())
	}
	off := store.Setting{Scope: store.ScopePC, ScopeID: "a", Key: KeyTray, Value: raw(protocol.TrayOff)}
	if got := Resolve(Target{AgentID: "a"}, []store.Setting{global, off}, nil, time.Now()); got.Policy.Tray != "" ||
		got.Policy.Version != plain.Version || got.Origins[KeyTray].Label() != "PC" {
		t.Errorf("am PC abgeschaltet: %+v", got.Policy)
	}
	old := e.ForVersion("0.10.2")
	if old.Policy.Tray != "" || old.Policy.Version != plain.Version || old.Withheld[KeyTray] != protocol.MinAgentTray || old.Policy.Validate() != nil {
		t.Errorf("alter Agent: %+v %v", old.Policy, old.Withheld)
	}
	if got := e.ForVersion(protocol.MinAgentTray); got.Policy.Version != e.Policy.Version || got.Withheld != nil {
		t.Errorf("neuer Agent: %+v", got.Policy)
	}
	// Sehr alte Agents: beide Felder zugleich zurückgehalten.
	both := Resolve(Target{AgentID: "a"}, []store.Setting{global, {Scope: store.ScopeGlobal, Key: KeyDefender, Value: raw(4)}}, nil, time.Now()).ForVersion("0.9.0")
	if len(both.Withheld) != 2 || both.Policy.Version != plain.Version {
		t.Errorf("beide Felder: %+v", both)
	}
	if ValidateValue(KeyTray, raw("alles")) == nil || ValidateValue(KeyTray, raw(1)) == nil {
		t.Error("unbekannter Wert angenommen")
	}
}

// Ausnahmen nach UpdateID (E48): ältere Agents bekommen sie nicht, denn sie
// lehnten die ganze Policy ab; alle anderen Ausnahmen bleiben dabei.
func TestUpdateExclusionForVersion(t *testing.T) {
	const uid = "11111111-2222-3333-4444-555555555555"
	kb := store.ExclusionRule{Scope: store.ScopeGlobal, Kind: protocol.ExclusionKB, Target: "KB5000001", Action: "exclude"}
	upd := store.ExclusionRule{Scope: store.ScopeGlobal, Kind: protocol.ExclusionUpdate, Target: uid, Action: "exclude"}
	now := time.Now()
	plain := Resolve(Target{AgentID: "a"}, nil, []store.ExclusionRule{kb}, now).Policy
	e := Resolve(Target{AgentID: "a"}, nil, []store.ExclusionRule{kb, upd}, now)
	if len(e.Policy.Exclusions) != 2 || e.Policy.Validate() != nil {
		t.Fatalf("%+v %v", e.Policy.Exclusions, e.Policy.Validate())
	}
	old := e.ForVersion("0.10.13").Policy
	if len(old.Exclusions) != 1 || old.Version != plain.Version || old.Validate() != nil {
		t.Errorf("alter Agent: %+v %v", old, old.Validate())
	}
	if got := e.ForVersion(protocol.MinAgentUpdateChoice).Policy; len(got.Exclusions) != 2 || got.Version != e.Policy.Version {
		t.Errorf("neuer Agent: %+v", got)
	}
	if len(e.Policy.Exclusions) != 2 {
		t.Error("ForVersion verändert die Vorlage")
	}
	if ok, _ := e.Policy.ExcludedUpdate(protocol.PendingUpdate{ID: "update:11111111", UpdateID: uid}, now); !ok {
		t.Error("Treiber nicht ausgenommen")
	}
	allow := upd
	allow.Scope, allow.ScopeID, allow.Action = store.ScopePC, "a", "allow"
	if got := Resolve(Target{AgentID: "a"}, nil, []store.ExclusionRule{upd, allow}, now); len(got.Policy.Exclusions) != 0 {
		t.Errorf("Freigabe am PC: %+v", got.Policy.Exclusions)
	}
}
