package arp

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// upgradeCode kennzeichnet das MSI des Agents über alle Versionen
// (installer/winfleet-agent.wxs).
const upgradeCode = "{9C4A642B-EC5C-40F8-B858-FB6EC7A85682}"

var procRelated = windows.NewLazySystemDLL("msi.dll").NewProc("MsiEnumRelatedProductsW")

// OwnProduct meldet den Eintrag des WinFleet-Agents: über den Upgrade-Code
// seines MSI, auch unter altem Namen, und zur Sicherheit über Name und
// Hersteller.
func OwnProduct(e Entry) bool {
	if strings.HasPrefix(strings.ToLower(e.Name), "winfleet") || strings.EqualFold(e.Publisher, "WinFleet") {
		return true
	}
	if !e.MSI {
		return false
	}
	code, err := windows.UTF16PtrFromString(upgradeCode)
	if err != nil || procRelated.Find() != nil {
		return false
	}
	for i := uintptr(0); i < 32; i++ {
		var buf [39]uint16
		if r, _, _ := procRelated.Call(uintptr(unsafe.Pointer(code)), 0, i, uintptr(unsafe.Pointer(&buf[0]))); r != 0 {
			return false
		}
		if strings.EqualFold(windows.UTF16ToString(buf[:]), e.Key) {
			return true
		}
	}
	return false
}
