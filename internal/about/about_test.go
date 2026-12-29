package about

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// LICENSE.txt im Quellcode und in WinFleet-Releases ist die reine EUPL. GitHub
// erkennt den deutschen Text nicht und zeigt nur „View license“.
func TestLicenseCopies(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, p := range []string{"LICENSE.txt", filepath.Join("tools", "release", "repo", "LICENSE.txt")} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(b), "\r\n", "\n") != EUPL() {
			t.Errorf("%s weicht von internal/about/eupl-1.2.txt ab", p)
		}
	}
}

func TestLicenseText(t *testing.T) {
	s := LicenseText()
	for _, want := range []string{"Lizenziert unter der EUPL", Source, "auf eigene Gefahr", "Privatperson",
		"arglistig verschwiegene", "8. Haftungsausschluss/Haftungsbeschränkung", "„Kompatible Lizenzen“"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q fehlt", want)
		}
	}
}
