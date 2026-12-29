//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// requireAdmin: Hyper-V und das Einhängen brauchen eine Konsole als
// Administrator.
func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("dafür braucht es eine Konsole als Administrator (Rechtsklick auf Terminal, „Als Administrator ausführen“)")
	}
	return nil
}

func freeSpace(dir string) (uint64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free uint64
	if windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil {
		return 0, false
	}
	return free, true
}

// runVMScript führt vm.ps1 in Windows PowerShell aus. Parameter und
// Zertifikate gehen nur über stdin.
func runVMScript(ctx context.Context, in scriptInput, out any, stderr io.Writer) ([]string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "winfleet-restore-ps-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := datadir.Protect(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "vm.ps1")
	f, err := lockedScript(path, vmScript)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	home := filepath.Join(sys, "WindowsPowerShell", "v1.0")
	cmd := exec.CommandContext(ctx, filepath.Join(home, "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	// Aus PowerShell 7 geerbt, fände Windows PowerShell seine Module nicht.
	for _, e := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(e), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "PSModulePath="+filepath.Join(home, "Modules"))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = stderr
	raw, runErr := cmd.Output()
	var res struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
		Notes []string        `json:"notes"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("PowerShell ohne lesbares Ergebnis: %w", errors.Join(runErr, err))
	}
	if !res.OK {
		return res.Notes, errors.New(res.Error)
	}
	return res.Notes, json.Unmarshal(res.Data, out)
}

// lockedScript schreibt das Skript und hält es geöffnet, sodass es bis zum
// Close niemand ändern, ersetzen oder löschen kann.
func lockedScript(path, text string) (*os.File, error) {
	// Windows PowerShell liest UTF-8 nur mit BOM.
	want := append([]byte("\xef\xbb\xbf"), text...)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	got, err := io.ReadAll(f)
	if err == nil && !bytes.Equal(got, want) {
		err = errors.New("Skript wurde verändert")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
