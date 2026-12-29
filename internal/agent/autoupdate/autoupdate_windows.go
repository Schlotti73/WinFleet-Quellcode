package autoupdate

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// WinRegistry greift auf die Registry unter Root zu, immer in der
// 64-Bit-Ansicht.
type WinRegistry struct {
	Root registry.Key
}

// Machine ist die Einstellung des Dienstes unter HKLM.
func Machine() *Manager { return New(WinRegistry{Root: registry.LOCAL_MACHINE}) }

func (r WinRegistry) open(key string, access uint32) (registry.Key, error) {
	return registry.OpenKey(r.Root, key, access|registry.WOW64_64KEY)
}

func (r WinRegistry) Exists(key string) (bool, error) {
	k, err := r.open(key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	k.Close()
	return true, nil
}

func (r WinRegistry) Get(key, name string) (uint32, bool, error) {
	k, err := r.open(key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
		// Ein Wert falschen Typs gilt als fehlend; Ensure überschreibt ihn.
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if typ != registry.DWORD || v > 0xFFFFFFFF {
		return 0, false, nil
	}
	return uint32(v), true, nil
}

func (r WinRegistry) Set(key, name string, v uint32) error {
	k, _, err := registry.CreateKey(r.Root, key, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
}

func (r WinRegistry) Delete(key, name string) error {
	k, err := r.open(key, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (r WinRegistry) RemoveIfEmpty(key string) error {
	k, err := r.open(key, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, err := k.Stat()
	k.Close()
	if err != nil {
		return err
	}
	if st.ValueCount > 0 || st.SubKeyCount > 0 {
		return nil
	}
	err = registry.DeleteKey(r.Root, key)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}
