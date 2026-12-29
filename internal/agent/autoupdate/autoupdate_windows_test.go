package autoupdate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// testManager arbeitet unter einem Wegwerfschlüssel in HKCU, nie an der
// echten Richtlinie unter HKLM.
func testManager(t *testing.T) (*Manager, WinRegistry, string) {
	t.Helper()
	b := make([]byte, 6)
	rand.Read(b)
	base := `Software\WinFleetTest-` + hex.EncodeToString(b)
	reg := WinRegistry{Root: registry.CURRENT_USER}
	t.Cleanup(func() { deleteTree(t, registry.CURRENT_USER, base) })
	return &Manager{Reg: reg, PolicyKey: base + `\Policies\WindowsUpdate\AU`, BackupKey: base + `\WinFleet\AutoUpdate`}, reg, base
}

func deleteTree(t *testing.T, root registry.Key, key string) {
	k, err := registry.OpenKey(root, key, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return
	}
	if err != nil {
		t.Errorf("Aufräumen %s: %v", key, err)
		return
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		deleteTree(t, root, key+`\`+s)
	}
	if err := registry.DeleteKey(root, key); err != nil && !errors.Is(err, registry.ErrNotExist) {
		t.Errorf("Aufräumen %s: %v", key, err)
	}
}

func TestWinRegistryRoundTrip(t *testing.T) {
	m, reg, base := testManager(t)
	// Der Elternschlüssel der Richtlinie existiert, AU nicht.
	if err := reg.Set(base+`\Policies`, "Marker", 1); err != nil {
		t.Fatal(err)
	}
	changed, err := m.Ensure()
	if err != nil || !changed {
		t.Fatalf("Ensure: changed=%v err=%v", changed, err)
	}
	for name, want := range map[string]uint32{"NoAutoUpdate": 0, "AUOptions": 2} {
		if v, ok, err := reg.Get(m.PolicyKey, name); err != nil || !ok || v != want {
			t.Errorf("%s = %d ok=%v err=%v, erwartet %d", name, v, ok, err, want)
		}
	}
	if changed, err := m.Ensure(); err != nil || changed {
		t.Fatalf("zweites Ensure: changed=%v err=%v", changed, err)
	}

	// Ein Wert vom Typ REG_SZ gilt als fehlend und wird ersetzt.
	k, _, err := registry.CreateKey(registry.CURRENT_USER, m.PolicyKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	k.SetStringValue("AUOptions", "4")
	k.Close()
	if changed, err := m.Ensure(); err != nil || !changed {
		t.Fatalf("Ensure nach REG_SZ: changed=%v err=%v", changed, err)
	}

	restored, err := m.Restore()
	if err != nil || !restored {
		t.Fatalf("Restore: restored=%v err=%v", restored, err)
	}
	for _, key := range []string{m.PolicyKey, parent(m.PolicyKey), m.BackupKey, parent(m.BackupKey)} {
		if ok, err := reg.Exists(key); err != nil || ok {
			t.Errorf("%s nach Restore vorhanden=%v err=%v", key, ok, err)
		}
	}
	if ok, _ := reg.Exists(base + `\Policies`); !ok {
		t.Error("vorhandener Elternschlüssel gelöscht")
	}
}
