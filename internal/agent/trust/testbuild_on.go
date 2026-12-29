//go:build releasetestkey

package trust

// Nur für VM-Proben: Dieser Build vertraut TestKey statt dem Offline-Schlüssel.
const testBuild = true
