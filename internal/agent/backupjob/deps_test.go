package backupjob

import (
	"os/exec"
	"strings"
	"testing"
)

// Der Agent hat keinen Schlüssel und kein Lesen (S7): Er darf weder das
// Repository noch Pakete des Servers einbinden.
func TestAgentDoesNotImportRepo(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go nicht gefunden")
	}
	for _, goos := range []string{"windows"} { // der Agent baut nur für Windows
		cmd := exec.Command(gobin, "list", "-deps", "github.com/Schlotti73/WinFleet/cmd/winfleet-agent")
		cmd.Env = append(cmd.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list (%s): %v", goos, err)
		}
		for _, p := range strings.Fields(string(out)) {
			if p == "github.com/Schlotti73/WinFleet/internal/backup/repo" ||
				strings.HasPrefix(p, "github.com/Schlotti73/WinFleet/internal/server/") {
				t.Errorf("Agent (%s) bindet %s ein", goos, p)
			}
		}
	}
}
