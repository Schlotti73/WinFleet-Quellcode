package backuprepo

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Vor dem Start fasst StartupCheck die Rechte nicht an, weil das mit der Zahl
// der Packs wächst; ProtectRepo stellt sie her, aber nur am eigenen
// Repository.
func TestProtectRepo(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	open := func() bool {
		sd, err := windows.GetNamedSecurityInfo(repoPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		must(t, err)
		return strings.Contains(sd.String(), ";;;BU)")
	}
	must(t, secure.Policy{SDDL: "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"}.EnsureDir(repoPath))
	if probs := StartupCheck(data); len(probs) != 0 || !open() {
		t.Fatalf("StartupCheck: %v, Rechte geändert %v", probs, !open())
	}
	c, err := LoadConfig(data)
	must(t, err)
	own := c.ID
	c.ID = backup.ID{1}
	must(t, saveConfig(data, c))
	if probs := ProtectRepo(data); len(probs) != 0 || !open() {
		t.Fatalf("fremdes Repository: %v, Rechte geändert %v", probs, !open())
	}
	c.ID = own
	must(t, saveConfig(data, c))
	if probs := ProtectRepo(data); len(probs) != 0 || open() {
		t.Fatalf("ProtectRepo: %v, noch offen %v", probs, open())
	}
}
