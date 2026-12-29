package protocol

import (
	"strings"
	"testing"
)

func TestBackupProgressValidate(t *testing.T) {
	ok := BackupProgress{Phase: BackupPhaseFiles, Volume: "C:", Total: BackupCount{Files: 10, Bytes: 100}, Done: BackupCount{Files: 1, Bytes: 10}, Read: 5}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*BackupProgress){
		"ohne Abschnitt":     func(p *BackupProgress) { p.Phase = "" },
		"fremder Abschnitt":  func(p *BackupProgress) { p.Phase = "files; calc" },
		"Volume zu lang":     func(p *BackupProgress) { p.Volume = strings.Repeat("x", 101) },
		"Volume mit Umbruch": func(p *BackupProgress) { p.Volume = "C:\n" },
		"Volume kein UTF-8":  func(p *BackupProgress) { p.Volume = "\xff" },
		"Total negativ":      func(p *BackupProgress) { p.Total.Bytes = -1 },
		"Done negativ":       func(p *BackupProgress) { p.Done.Files = -1 },
		"Read negativ":       func(p *BackupProgress) { p.Read = -1 },
	} {
		p := ok
		change(&p)
		if p.Validate() == nil {
			t.Errorf("%s angenommen", name)
		}
	}
}
