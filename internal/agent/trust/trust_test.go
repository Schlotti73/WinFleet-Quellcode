package trust

import (
	"errors"
	"testing"
)

// Der eingecheckte Schlüssel muss lesbar sein; ein Build ohne Tag vertraut
// nie einem Testschlüssel.
func TestReleaseKey(t *testing.T) {
	TestKey = "00"
	defer func() { TestKey = "" }()
	k, err := ReleaseKey()
	if err != nil || len(k) != 32 {
		t.Fatalf("eingebauter Schlüssel: %v", err)
	}
	if TestBuild() {
		t.Error("Build ohne Tag meldet Test-Build")
	}
}

// Solange der Notfallschlüssel nicht erzeugt ist, steht ein Platzhalter in
// der Datei; dann gibt es keine Schlüsselwechsel.
func TestReserve(t *testing.T) {
	k, err := ReserveKey()
	switch {
	case err == nil && len(k) == 32:
	case errors.Is(err, ErrNoReserve):
	default:
		t.Fatalf("Notfallschlüssel: %v", err)
	}
	if _, err := parseKey("# nur Kommentar\n"); !errors.Is(err, errPlaceholder) {
		t.Errorf("Platzhalter: %v", err)
	}
	if _, err := parseKey("00\n11\n"); err == nil {
		t.Error("zwei Schlüssel angenommen")
	}
}
