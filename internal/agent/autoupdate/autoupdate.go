// Package autoupdate hält die automatische Installation von Windows Update
// aus (E19), damit allein WinFleet installiert und Wartungsfenster und
// KB-Ausnahmen wirken.
//
// Der Agent setzt die Richtlinie „Automatische Updates konfigurieren“ auf 2
// (nur benachrichtigen): NoAutoUpdate=0 und AUOptions=2 unter PolicyKey.
// Die Suche über die COM-API bleibt davon unberührt. Beim ersten Setzen
// sichert er den vorherigen Stand unter BackupKey, nicht in der Ablage, damit
// die Sicherung einen neuen Beitritt übersteht. Beim Deinstallieren (purge)
// stellt Restore diesen Stand wieder her.
package autoupdate

import (
	"fmt"
	"strings"
)

// Schlüssel unter HKLM.
const (
	PolicyKey = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	BackupKey = `SOFTWARE\WinFleet\AutoUpdate`
)

// Werte der Richtlinie und ihr Sollwert.
var wanted = []struct {
	name  string
	value uint32
}{{"NoAutoUpdate", 0}, {"AUOptions", 2}}

// Werte in BackupKey neben den gesicherten Richtlinienwerten. Saved steht
// zuletzt: Fehlt es, ist die Sicherung unvollständig und wird neu
// geschrieben.
const (
	savedValue         = "Saved"
	keyExistedValue    = "PolicyKeyExisted"
	parentExistedValue = "ParentKeyExisted"
)

// Registry sind die Zugriffe auf DWORD-Werte unter einer festen Wurzel.
// Tests ersetzen sie.
type Registry interface {
	// Exists meldet, ob der Schlüssel existiert.
	Exists(key string) (bool, error)
	// Get liefert den Wert; ok ist falsch, wenn er oder der Schlüssel fehlt
	// oder kein DWORD ist.
	Get(key, name string) (v uint32, ok bool, err error)
	// Set legt den Schlüssel bei Bedarf an und schreibt den Wert.
	Set(key, name string, v uint32) error
	// Delete löscht den Wert; fehlt er oder der Schlüssel, ist das kein Fehler.
	Delete(key, name string) error
	// RemoveIfEmpty löscht den Schlüssel, wenn er weder Werte noch
	// Unterschlüssel hat; fehlt er, ist das kein Fehler.
	RemoveIfEmpty(key string) error
}

// Manager setzt, prüft und nimmt die Einstellung zurück.
type Manager struct {
	Reg       Registry
	PolicyKey string
	BackupKey string
}

// New arbeitet mit den festen Schlüsseln.
func New(reg Registry) *Manager {
	return &Manager{Reg: reg, PolicyKey: PolicyKey, BackupKey: BackupKey}
}

// Ensure stellt die Richtlinie her. changed ist wahr, wenn sie abwich und
// jetzt gesetzt ist.
func (m *Manager) Ensure() (changed bool, err error) {
	ok, err := m.current()
	if err != nil || ok {
		return false, err
	}
	saved, _, err := m.Reg.Get(m.BackupKey, savedValue)
	if err != nil {
		return false, err
	}
	if saved != 1 {
		if err := m.backup(); err != nil {
			return false, fmt.Errorf("vorherigen Stand sichern: %w", err)
		}
	}
	for _, w := range wanted {
		if err := m.Reg.Set(m.PolicyKey, w.name, w.value); err != nil {
			return false, fmt.Errorf("%s setzen: %w", w.name, err)
		}
	}
	return true, nil
}

// current meldet, ob alle Werte dem Soll entsprechen.
func (m *Manager) current() (bool, error) {
	for _, w := range wanted {
		v, ok, err := m.Reg.Get(m.PolicyKey, w.name)
		if err != nil {
			return false, err
		}
		if !ok || v != w.value {
			return false, nil
		}
	}
	return true, nil
}

func (m *Manager) backup() error {
	// Reste einer abgebrochenen Sicherung zuerst entfernen.
	for _, name := range m.backupNames() {
		if err := m.Reg.Delete(m.BackupKey, name); err != nil {
			return err
		}
	}
	for _, w := range wanted {
		v, ok, err := m.Reg.Get(m.PolicyKey, w.name)
		if err != nil {
			return err
		}
		if ok {
			if err := m.Reg.Set(m.BackupKey, w.name, v); err != nil {
				return err
			}
		}
	}
	for name, key := range map[string]string{keyExistedValue: m.PolicyKey, parentExistedValue: parent(m.PolicyKey)} {
		ex, err := m.Reg.Exists(key)
		if err != nil {
			return err
		}
		if err := m.Reg.Set(m.BackupKey, name, b2u(ex)); err != nil {
			return err
		}
	}
	return m.Reg.Set(m.BackupKey, savedValue, 1)
}

// Restore stellt den gesicherten Stand her und löscht die Sicherung. Ohne
// Sicherung ändert es nichts; restored ist dann falsch.
func (m *Manager) Restore() (restored bool, err error) {
	saved, _, err := m.Reg.Get(m.BackupKey, savedValue)
	if err != nil || saved != 1 {
		return false, err
	}
	for _, w := range wanted {
		v, ok, err := m.Reg.Get(m.BackupKey, w.name)
		if err != nil {
			return false, err
		}
		if ok {
			err = m.Reg.Set(m.PolicyKey, w.name, v)
		} else {
			err = m.Reg.Delete(m.PolicyKey, w.name)
		}
		if err != nil {
			return false, fmt.Errorf("%s zurücksetzen: %w", w.name, err)
		}
	}
	// Selbst angelegte Schlüssel entfernen, aber nur, wenn niemand sonst
	// etwas hineingeschrieben hat.
	for _, x := range []struct{ flag, key string }{{keyExistedValue, m.PolicyKey}, {parentExistedValue, parent(m.PolicyKey)}} {
		ex, _, err := m.Reg.Get(m.BackupKey, x.flag)
		if err != nil {
			return false, err
		}
		if ex == 0 {
			if err := m.Reg.RemoveIfEmpty(x.key); err != nil {
				return false, err
			}
		}
	}
	for _, name := range m.backupNames() {
		if err := m.Reg.Delete(m.BackupKey, name); err != nil {
			return true, err
		}
	}
	if err := m.Reg.RemoveIfEmpty(m.BackupKey); err != nil {
		return true, err
	}
	return true, m.Reg.RemoveIfEmpty(parent(m.BackupKey))
}

func (m *Manager) backupNames() []string {
	names := []string{savedValue, keyExistedValue, parentExistedValue}
	for _, w := range wanted {
		names = append(names, w.name)
	}
	return names
}

func parent(key string) string {
	if i := strings.LastIndexByte(key, '\\'); i > 0 {
		return key[:i]
	}
	return key
}

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}
