package reboot

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry-Schlüssel, deren Vorhandensein einen ausstehenden Neustart
// anzeigt. PendingFileRenameOperations bleibt außen vor: Viele Installer
// setzen es, ohne dass Windows Update wartet.
var pendingKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
}

// Pending meldet, ob Windows auf einen Neustart wartet.
func Pending() (bool, error) {
	for _, k := range pendingKeys {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("%s: %w", k, err)
		}
		key.Close()
		return true, nil
	}
	return false, nil
}

var procTick = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

// BootTime ist der Zeitpunkt des letzten Systemstarts.
func BootTime() time.Time {
	ms, _, _ := procTick.Call()
	up := time.Duration(ms) * time.Millisecond
	return time.Now().Add(-up).Truncate(time.Second)
}

// Shutdown löst den Neustart mit Windows-Bordmitteln aus: shutdown.exe mit
// absolutem Pfad, Frist und Kommentar. Angemeldete Nutzer sehen die Warnung
// ohne einen Helfer in ihrer Sitzung. /d p:2:17 kennzeichnet einen geplanten
// Neustart für ein Betriebssystem-Update.
func Shutdown(delaySeconds int, comment string) error {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	exe := filepath.Join(root, "System32", "shutdown.exe")
	if len([]rune(comment)) > 500 {
		comment = string([]rune(comment)[:500])
	}
	out, err := exec.Command(exe, "/r", "/t", fmt.Sprint(delaySeconds), "/c", comment, "/d", "p:2:17").CombinedOutput()
	if err != nil {
		return fmt.Errorf("shutdown.exe: %w: %s", err, out)
	}
	return nil
}
