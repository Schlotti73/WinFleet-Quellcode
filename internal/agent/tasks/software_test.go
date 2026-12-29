package tasks

import (
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestInterruptedReinstall(t *testing.T) {
	j := &winget.Journal{Path: filepath.Join(t.TempDir(), "reinstall.json")}
	w := &Winget{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	hook := w.Interrupted(j)

	if d, _ := hook(protocol.Command{ID: "a", Name: protocol.CmdWingetReinstall}); d != "" {
		t.Errorf("ohne Stand: %q", d)
	}
	if err := j.Save(winget.ReinstallState{CommandID: "b", Package: "Igor.Seven", Step: protocol.StepInstall, From: "25.01", Restore: "25.01"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := hook(protocol.Command{ID: "a", Name: protocol.CmdWingetReinstall}); d != "" {
		t.Errorf("fremder Auftrag: %q", d)
	}
	d, raw := hook(protocol.Command{ID: "b", Name: protocol.CmdWingetReinstall})
	if !strings.Contains(d, "Neuinstallation") {
		t.Errorf("Text: %q", d)
	}
	var data protocol.UpgradeData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	if data.Package.ID != "Igor.Seven" || data.Package.Step != protocol.StepInstall || data.Package.Error != protocol.ErrCodeInterrupted {
		t.Errorf("Daten: %+v", data.Package)
	}
	if st, _ := j.Load(); st != nil {
		t.Error("Stand nicht gelöscht")
	}
	if !w.soon {
		t.Error("Inventar nicht vorgezogen")
	}

	// Im Lauf: Das Paket steht im Teil winget.
	_ = j.Save(winget.ReinstallState{CommandID: "c", Package: "Igor.Seven", Step: protocol.StepRestore})
	_, raw = hook(protocol.Command{ID: "c", Name: protocol.CmdRunNow})
	var run protocol.RunData
	if err := json.Unmarshal(raw, &run); err != nil || run.Winget == nil || len(run.Winget.Packages) != 1 ||
		run.Winget.Packages[0].Step != protocol.StepRestore {
		t.Errorf("Lauf: %+v, %v", run, err)
	}
}
