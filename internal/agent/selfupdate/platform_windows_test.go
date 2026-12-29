package selfupdate

import (
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/Schlotti73/WinFleet/internal/agent/service"
)

// Der Aufruf von RegFlushKey über advapi32 an einem Schlüssel, den jeder
// öffnen darf.
func TestFlushKey(t *testing.T) {
	if err := flushKey(registry.CURRENT_USER, `Software`); err != nil {
		t.Fatal(err)
	}
}

// TaskCache dürfen nur SYSTEM und Administratoren öffnen; der Wächter läuft
// als SYSTEM.
func TestFlushTaskCache(t *testing.T) {
	if !service.IsElevated() {
		t.Skip("braucht Administratorrechte")
	}
	if err := flushTaskCache(); err != nil {
		t.Fatal(err)
	}
}
