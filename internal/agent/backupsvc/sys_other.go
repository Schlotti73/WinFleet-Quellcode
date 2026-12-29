//go:build !windows

package backupsvc

// OnBattery gibt es nur auf Windows.
func OnBattery() (bool, error) { return false, nil }

// Metered gibt es nur auf Windows.
func Metered() (bool, error) { return false, nil }

// Background führt f einfach aus.
func Background(f func()) { f() }
