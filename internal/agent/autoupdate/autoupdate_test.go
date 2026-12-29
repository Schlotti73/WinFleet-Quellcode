package autoupdate

import (
	"errors"
	"maps"
	"strings"
	"testing"
)

// memReg ist eine Registry im Speicher. Set legt wie CreateKey auch die
// übergeordneten Schlüssel an.
type memReg struct {
	keys map[string]map[string]uint32
	fail error
}

func newMem(existing ...string) *memReg {
	r := &memReg{keys: map[string]map[string]uint32{}}
	for _, k := range existing {
		r.create(k)
	}
	return r
}

func (r *memReg) create(key string) map[string]uint32 {
	for p := key; ; p = parent(p) {
		if _, ok := r.keys[p]; !ok {
			r.keys[p] = map[string]uint32{}
		}
		if parent(p) == p {
			break
		}
	}
	return r.keys[key]
}

func (r *memReg) Exists(key string) (bool, error) { _, ok := r.keys[key]; return ok, nil }

func (r *memReg) Get(key, name string) (uint32, bool, error) {
	v, ok := r.keys[key][name]
	return v, ok, nil
}

func (r *memReg) Set(key, name string, v uint32) error {
	if r.fail != nil {
		return r.fail
	}
	r.create(key)[name] = v
	return nil
}

func (r *memReg) Delete(key, name string) error {
	delete(r.keys[key], name)
	return nil
}

func (r *memReg) RemoveIfEmpty(key string) error {
	vals, ok := r.keys[key]
	if !ok || len(vals) > 0 {
		return nil
	}
	for k := range r.keys {
		if strings.HasPrefix(k, key+`\`) {
			return nil
		}
	}
	delete(r.keys, key)
	return nil
}

func (r *memReg) values(key string) map[string]uint32 { return maps.Clone(r.keys[key]) }

const winKey = `SOFTWARE\Policies\Microsoft\Windows`

func TestEnsureAndRestoreFresh(t *testing.T) {
	r := newMem(winKey, `SOFTWARE\WinFleet\Enroll`)
	m := New(r)
	changed, err := m.Ensure()
	if err != nil || !changed {
		t.Fatalf("Ensure: changed=%v err=%v", changed, err)
	}
	if got := r.values(PolicyKey); !maps.Equal(got, map[string]uint32{"NoAutoUpdate": 0, "AUOptions": 2}) {
		t.Fatalf("Richtlinie %v", got)
	}
	if got := r.values(BackupKey); !maps.Equal(got, map[string]uint32{"Saved": 1, "PolicyKeyExisted": 0, "ParentKeyExisted": 0}) {
		t.Fatalf("Sicherung %v", got)
	}
	if changed, err := m.Ensure(); err != nil || changed {
		t.Fatalf("zweites Ensure: changed=%v err=%v", changed, err)
	}

	restored, err := m.Restore()
	if err != nil || !restored {
		t.Fatalf("Restore: restored=%v err=%v", restored, err)
	}
	for _, k := range []string{PolicyKey, parent(PolicyKey), BackupKey} {
		if ok, _ := r.Exists(k); ok {
			t.Errorf("%s noch vorhanden", k)
		}
	}
	// Vorhandene Schlüssel bleiben: Windows-Richtlinien und der Rest von WinFleet.
	for _, k := range []string{winKey, `SOFTWARE\WinFleet\Enroll`} {
		if ok, _ := r.Exists(k); !ok {
			t.Errorf("%s gelöscht", k)
		}
	}
}

func TestEnsureKeepsFirstBackup(t *testing.T) {
	r := newMem()
	r.Set(PolicyKey, "AUOptions", 4)
	r.Set(PolicyKey, "ScheduledInstallDay", 0)
	m := New(r)
	if changed, err := m.Ensure(); err != nil || !changed {
		t.Fatalf("Ensure: changed=%v err=%v", changed, err)
	}
	// Jemand stellt wieder auf automatisch: Ensure korrigiert, die Sicherung
	// behält den Stand vor WinFleet.
	r.Set(PolicyKey, "AUOptions", 4)
	r.Set(PolicyKey, "NoAutoUpdate", 1)
	if changed, err := m.Ensure(); err != nil || !changed {
		t.Fatalf("Ensure nach Änderung: changed=%v err=%v", changed, err)
	}
	if got := r.values(BackupKey); got["AUOptions"] != 4 || len(got) != 4 {
		t.Fatalf("Sicherung %v", got)
	}
	if _, err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if got := r.values(PolicyKey); !maps.Equal(got, map[string]uint32{"AUOptions": 4, "ScheduledInstallDay": 0}) {
		t.Fatalf("nach Restore %v", got)
	}
}

func TestRestoreKeepsForeignValues(t *testing.T) {
	r := newMem(winKey)
	m := New(r)
	m.Ensure()
	// Nach WinFleet schreibt jemand eine eigene Richtlinie in denselben Schlüssel.
	r.Set(PolicyKey, "AlwaysAutoRebootAtScheduledTime", 1)
	if _, err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if got := r.values(PolicyKey); !maps.Equal(got, map[string]uint32{"AlwaysAutoRebootAtScheduledTime": 1}) {
		t.Fatalf("nach Restore %v", got)
	}
}

func TestAlreadySet(t *testing.T) {
	r := newMem()
	r.Set(PolicyKey, "NoAutoUpdate", 0)
	r.Set(PolicyKey, "AUOptions", 2)
	m := New(r)
	if changed, err := m.Ensure(); err != nil || changed {
		t.Fatalf("Ensure: changed=%v err=%v", changed, err)
	}
	if ok, _ := r.Exists(BackupKey); ok {
		t.Fatal("Sicherung angelegt, obwohl nichts geändert wurde")
	}
	if restored, err := m.Restore(); err != nil || restored {
		t.Fatalf("Restore ohne Sicherung: restored=%v err=%v", restored, err)
	}
	if got := r.values(PolicyKey); len(got) != 2 {
		t.Fatalf("Richtlinie verändert: %v", got)
	}
}

func TestIncompleteBackupIsRewritten(t *testing.T) {
	r := newMem()
	r.Set(PolicyKey, "AUOptions", 3)
	// Rest einer abgebrochenen Sicherung ohne Saved, mit falschem Wert.
	r.Set(BackupKey, "AUOptions", 9)
	r.Set(BackupKey, "NoAutoUpdate", 7)
	m := New(r)
	if _, err := m.Ensure(); err != nil {
		t.Fatal(err)
	}
	if got := r.values(BackupKey); got["AUOptions"] != 3 || got["Saved"] != 1 {
		t.Fatalf("Sicherung %v", got)
	}
	if _, ok := r.values(BackupKey)["NoAutoUpdate"]; ok {
		t.Fatal("alter Rest NoAutoUpdate in der Sicherung")
	}
}

func TestEnsureError(t *testing.T) {
	r := newMem()
	r.fail = errors.New("Zugriff verweigert")
	if changed, err := New(r).Ensure(); err == nil || changed {
		t.Fatalf("Ensure: changed=%v err=%v", changed, err)
	}
	if ok, _ := r.Exists(PolicyKey); ok {
		t.Fatal("Richtlinie trotz Fehler angelegt")
	}
}
