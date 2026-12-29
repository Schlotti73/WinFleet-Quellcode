// Package enrollreg liest die Beitrittsdaten, die das MSI hinterlegt.
//
// Das MSI schreibt Server, CA-Fingerabdruck und Token in
// HKLM\SOFTWARE\WinFleet\Enroll, mit Rechten nur für SYSTEM und
// Administratoren (geschützt ohne Vererbung). Das übernimmt die Aktion
// WriteEnrollData (installer/EnrollAction), nicht die Registry-Tabelle des
// MSI, deren Werte im ausführlichen Log stünden. So steht das Token weder im
// Installationslog noch in einer Befehlszeile. Der Dienst tritt damit beim
// ersten Start bei und löscht danach den Schlüssel.
package enrollreg

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// KeyPath ist der Schlüssel unter HKLM.
const KeyPath = `SOFTWARE\WinFleet\Enroll`

// Data sind die Beitrittsdaten.
type Data struct {
	Server      string
	Fingerprint string
	Token       string
}

// Source liest und löscht die Daten.
type Source struct{}

// Load liefert die Daten; ok ist falsch, wenn keine hinterlegt sind.
func (Source) Load() (Data, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, KeyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return Data{}, false, nil
	}
	if err != nil {
		return Data{}, false, err
	}
	defer k.Close()
	var d Data
	for name, dst := range map[string]*string{"Server": &d.Server, "CAFingerprint": &d.Fingerprint, "Token": &d.Token} {
		v, _, err := k.GetStringValue(name)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return Data{}, false, err
		}
		*dst = strings.TrimSpace(v)
	}
	if d.Server == "" && d.Fingerprint == "" && d.Token == "" {
		return Data{}, false, nil
	}
	return d, true, nil
}

// Clear löscht das Token und den Schlüssel. Fehlt er, ist das kein Fehler.
func (Source) Clear() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, KeyPath, registry.SET_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Erst das Token überschreiben und löschen, dann den Schlüssel: Gelingt
	// das Löschen des Schlüssels nicht (etwa offene Handles), ist das Token
	// trotzdem weg.
	k.SetStringValue("Token", "")
	k.DeleteValue("Token")
	k.Close()
	err = registry.DeleteKey(registry.LOCAL_MACHINE, KeyPath)
	if errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil
	}
	return err
}
