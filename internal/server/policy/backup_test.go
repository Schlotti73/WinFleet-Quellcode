package policy

import (
	"encoding/json"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestResolveBackup(t *testing.T) {
	tgt := Target{AgentID: "pc1", GroupID: 7, GroupName: "Pilot"}
	// Ohne Einstellung ist die Sicherung aus.
	e := ResolveBackup(tgt, nil, BackupExtra{})
	if e.Enabled || e.Active() || e.Version() != "" || e.Policy.Validate() != nil {
		t.Fatalf("Vorgabe: %+v", e)
	}
	win := []protocol.Window{{Days: []int{0, 1, 2, 3, 4, 5, 6}, Start: "22:00", Minutes: 240}}
	settings := []store.Setting{
		{Scope: store.ScopeGroup, ScopeID: "7", Key: KeyBackupEnabled, Value: raw(true)},
		{Scope: store.ScopeGroup, ScopeID: "8", Key: KeyBackupEnabled, Value: raw(true)}, // andere Gruppe
		{Scope: store.ScopeGlobal, Key: KeyBackupWindows, Value: raw(win)},
		{Scope: store.ScopeGlobal, Key: KeyBackupRules, Value: raw([]string{"*.iso", `D:\Spiele`})},
		{Scope: store.ScopeGroup, ScopeID: "7", Key: KeyBackupRules, Value: raw([]string{`*.ISO`, `{Profil}\Downloads`})},
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyBackupRules, Value: raw([]string{`D:\..\x`})}, // kaputt: übergangen
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyBackupHyperV, Value: raw(true)},
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyBackupFullRead, Value: raw(0)},            // kaputt
		{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyWindows, Value: raw([]protocol.Window{})}, // keine Sicherung
	}
	extra := BackupExtra{RepoVolumes: []string{"aabbccdd-0000-4000-8000-00112233aabb"}}
	e = ResolveBackup(tgt, settings, extra)
	p := e.Policy
	if !e.Active() || e.Version() != p.Version || p.Validate() != nil {
		t.Fatalf("eingeschaltet: %+v %v", e, p.Validate())
	}
	if e.Origins[KeyBackupEnabled].Label() != "Gruppe Pilot" || len(p.Windows) != 1 || !p.HyperV || e.Origins[KeyBackupHyperV].Label() != "PC" {
		t.Errorf("Werte: %+v %+v", p, e.Origins)
	}
	if p.FullReadDays != protocol.DefaultFullReadDays || e.Origins[KeyBackupFullRead].Label() != "Standard" {
		t.Errorf("kaputter Wert nicht übergangen: %d", p.FullReadDays)
	}
	// Regeln aller Bereiche zusammen, doppelte nur einmal.
	want := []string{"*.iso", `D:\Spiele`, `{Profil}\Downloads`}
	if len(p.Rules) != len(want) || len(e.Rules) != len(want) {
		t.Fatalf("Regeln: %v", p.Rules)
	}
	for i := range want {
		if p.Rules[i] != want[i] {
			t.Errorf("Regel %d: %s", i, p.Rules[i])
		}
	}
	if e.Rules[2].Origin.Label() != "Gruppe Pilot" || e.Rules[0].Origin.Label() != "global" {
		t.Errorf("Herkunft: %+v", e.Rules)
	}
	if len(p.RepoVolumes) != 1 {
		t.Errorf("Volumes: %v", p.RepoVolumes)
	}
	// Eine Änderung ändert die Version.
	settings = append(settings, store.Setting{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyBackupMetered, Value: raw(true)})
	if ResolveBackup(tgt, settings, extra).Version() == e.Version() {
		t.Error("Version unverändert")
	}
	// Ausschalten auf PC-Ebene gewinnt.
	settings = append(settings, store.Setting{Scope: store.ScopePC, ScopeID: "pc1", Key: KeyBackupEnabled, Value: raw(false)})
	if e := ResolveBackup(tgt, settings, extra); e.Active() || e.Version() != "" {
		t.Error("PC ausgeschaltet, trotzdem aktiv")
	}
	// Kaputte Zusatzdaten: lieber keine Sicherung als eine abgelehnte Policy.
	if e := ResolveBackup(tgt, settings[:1], BackupExtra{RepoVolumes: []string{"F:"}}); e.Active() {
		t.Error("ungültige Zusatzdaten aktiv")
	}
}

func TestBackupForAgentVersion(t *testing.T) {
	d := Data{Settings: []store.Setting{{Scope: store.ScopeGlobal, Key: KeyBackupEnabled, Value: raw(true)}}, Groups: map[int64]string{}}
	for v, active := range map[string]bool{"0.9.18": false, "": false, "0.10.0": true, "1.0.0": true} {
		e := d.BackupFor(store.Agent{ID: "pc1", AgentVersion: v})
		if e.Active() != active || e.TooOld == active {
			t.Errorf("Agent %q: aktiv %v, zu alt %v", v, e.Active(), e.TooOld)
		}
	}
	// Ohne Sicherung ist auch ein alter Agent nicht „zu alt“.
	if e := (Data{Groups: map[int64]string{}}).BackupFor(store.Agent{ID: "pc1", AgentVersion: "0.9.0"}); e.TooOld {
		t.Error("zu alt ohne Sicherung")
	}
}

func TestValidateBackupValue(t *testing.T) {
	good := map[string]any{KeyBackupEnabled: true, KeyBackupRules: []string{"*.iso"}, KeyBackupBandwidth: 1000,
		KeyBackupWindows: []protocol.Window{}, KeyBackupFullRead: 7, KeyBackupSystemDirs: true}
	for k, v := range good {
		if err := ValidateBackupValue(k, raw(v)); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	bad := map[string]json.RawMessage{KeyBackupEnabled: raw("ja"), KeyBackupRules: raw([]string{"; calc"}),
		KeyBackupBandwidth: raw(-5), KeyBackupWindows: json.RawMessage(`null`), KeyBackupFullRead: raw(40),
		"backup_include": raw([]string{`C:\`}), KeyReboot: raw("never")}
	for k, v := range bad {
		if ValidateBackupValue(k, v) == nil {
			t.Errorf("%s=%s angenommen", k, v)
		}
	}
	// Die Schlüssel der Sicherung sind keine der übrigen Policy.
	for _, k := range BackupKeys {
		if ValidateValue(k, raw(true)) == nil {
			t.Errorf("%s gilt als Policy-Schlüssel", k)
		}
	}
}

func TestBackupMarkersOfServer(t *testing.T) {
	vol := "11111111-2222-3333-4444-555555555555"
	sha := "0000000000000000000000000000000000000000000000000000000000000000"
	server := protocol.Marker{Volume: vol, Path: `\ProgramData\WinFleet`, SHA256: sha}
	pcm := protocol.Marker{Volume: vol, Path: `\Spiele`, SHA256: sha}
	d := Data{Settings: []store.Setting{{Scope: store.ScopeGlobal, Key: KeyBackupEnabled, Value: raw(true)}}, Groups: map[int64]string{},
		BackupMarkers: map[string][]protocol.Marker{"": {server}, "pc1": {pcm, {Volume: vol, Path: `\programdata\winfleet`, SHA256: sha}}},
		RepoVolumes:   []string{vol}}
	e := d.BackupFor(store.Agent{ID: "pc1", AgentVersion: "0.10.0"})
	if !e.Active() || len(e.Policy.Markers) != 2 || e.Policy.Markers[0] != server || len(e.Policy.RepoVolumes) != 1 {
		t.Fatalf("pc1: %+v", e.Policy)
	}
	if e := d.BackupFor(store.Agent{ID: "pc2", AgentVersion: "0.10.0"}); len(e.Policy.Markers) != 1 || e.Policy.Markers[0] != server {
		t.Fatalf("pc2: %+v", e.Policy.Markers)
	}
}
