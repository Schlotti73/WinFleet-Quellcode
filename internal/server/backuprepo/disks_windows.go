package backuprepo

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// DisksSupported: Hier gibt es die Prüfung der Festplatten.
const DisksSupported = true

//go:embed disks_windows.ps1
var diskScript string

// readRawDisks liest über das mitgelieferte Windows PowerShell nur lesend,
// was Windows über die Festplatten weiß. Das Skript ist fest eingebaut; die
// Ordner kommen als Daten über stdin, nie als Teil des Skripts.
func readRawDisks(ctx context.Context, paths []string, since time.Time) (rawDisks, error) {
	var out rawDisks
	in, err := json.Marshal(map[string]any{"paths": paths, "since": since.UnixMilli()})
	if err != nil {
		return out, err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return out, err
	}
	home := filepath.Join(sys, `WindowsPowerShell\v1.0`)
	cmd := exec.CommandContext(ctx, filepath.Join(home, "powershell.exe"),
		"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", diskScript)
	cmd.Dir = sys
	// Module nur aus dem Systemordner, nicht aus dem Profil des Aufrufers.
	cmd.Env = append(cmd.Environ(), "PSModulePath="+filepath.Join(home, "Modules"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.WaitDelay = 5 * time.Second
	// Base64, weil stdin sonst in der Codepage der Konsole gelesen würde.
	cmd.Stdin = bytes.NewReader([]byte(base64.StdEncoding.EncodeToString(in)))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		msg := bytes.TrimSpace(stderr.Bytes())
		return out, fmt.Errorf("Festplatten lesen: %w %s", err, msg[:min(len(msg), 300)])
	}
	b, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(stdout.Bytes())))
	if err != nil {
		return out, fmt.Errorf("Festplatten lesen: unerwartete Ausgabe: %w", err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("Festplatten lesen: %w", err)
	}
	if len(out.Disks) != len(paths) {
		return out, fmt.Errorf("Festplatten lesen: %d Antworten für %d Ordner", len(out.Disks), len(paths))
	}
	return out, nil
}
