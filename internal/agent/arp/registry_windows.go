package arp

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// WinRegistry liest HKLM in beiden Sichten.
type WinRegistry struct{}

func viewFlag(view string) uint32 {
	if view == "X86" {
		return registry.WOW64_32KEY
	}
	return registry.WOW64_64KEY
}

func openEntry(id string) (registry.Key, string, error) {
	view, key, ok := protocol.SplitSoftwareEntry(id)
	if !ok {
		return 0, "", fmt.Errorf("%q ist keine Kennung eines maschinenweiten Programms", id)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey+`\`+key, registry.READ|viewFlag(view))
	return k, key, err
}

// Get erfüllt Registry.
func (WinRegistry) Get(id string) (Entry, bool, error) {
	k, key, err := openEntry(id)
	if errors.Is(err, registry.ErrNotExist) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, err
	}
	defer k.Close()
	return readEntry(k, id, key), true, nil
}

// List erfüllt Registry. Einträge mit einer Kennung, die software.remove
// nicht annähme, fehlen; ihr Ordner zählt damit auch nicht als genannt.
func (WinRegistry) List() ([]Entry, error) {
	var out []Entry
	for _, view := range []string{"X64", "X86"} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.READ|viewFlag(view))
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names, err := root.ReadSubKeyNames(-1)
		root.Close()
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			id := `ARP\Machine\` + view + `\` + n
			if e, ok, err := (WinRegistry{}).Get(id); err == nil && ok {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func readEntry(k registry.Key, id, key string) Entry {
	text := func(name string) string {
		v, typ, err := k.GetStringValue(name)
		if err != nil {
			return ""
		}
		if typ == registry.EXPAND_SZ {
			if x, err := registry.ExpandString(v); err == nil {
				v = x
			}
		}
		return strings.TrimSpace(v)
	}
	num := func(name string) uint64 {
		v, _, err := k.GetIntegerValue(name)
		if err != nil {
			return 0
		}
		return v
	}
	e := Entry{ID: id, Key: key, Name: text("DisplayName"), Version: text("DisplayVersion"), Publisher: text("Publisher"),
		InstallLocation: text("InstallLocation"), QuietUninstall: text("QuietUninstallString"), Uninstall: text("UninstallString"),
		MSI: num("WindowsInstaller") == 1, NoRemove: num("NoRemove") != 0, SystemComponent: num("SystemComponent") != 0}
	// EstimatedSize steht in KB.
	if kb := num("EstimatedSize"); kb > 0 && kb <= protocol.MaxInventorySize/1024 {
		e.Size = int64(kb) * 1024
	}
	return e
}
