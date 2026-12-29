// Package sysinfo liefert Rechnername und Betriebssystem für Beitritt und
// Heartbeat.
package sysinfo

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// OS liest die Windows-Version. Die Build-Nummer kommt aus RtlGetVersion,
// weil GetVersionEx ohne Manifest eine falsche Version meldet.
func OS() (protocol.OSInfo, error) {
	v := windows.RtlGetVersion()
	info := protocol.OSInfo{
		Family:  "windows",
		Version: fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber),
		Build:   int(v.BuildNumber),
		Arch:    nativeArch(),
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if ed, _, err := k.GetStringValue("EditionID"); err == nil && len(ed) <= 64 {
			info.Edition = ed
		}
	}
	return info, nil
}

// nativeArch meldet die Architektur des Systems, nicht die des Programms.
// Ein amd64-Agent unter Emulation auf ARM64 wird so erkannt.
func nativeArch() string {
	var proc, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &proc, &native); err == nil {
		switch native {
		case 0x8664:
			return "amd64"
		case 0xAA64:
			return "arm64"
		case 0x014c:
			return "386"
		}
	}
	return runtime.GOARCH
}

// Hostname liefert den Rechnernamen ohne Domäne.
func Hostname() (string, error) {
	h, err := os.Hostname()
	if err != nil {
		return "", err
	}
	h, _, _ = strings.Cut(h, ".")
	if !protocol.ValidHostname(h) {
		return "", fmt.Errorf("Rechnername %q ist nicht zulässig", h)
	}
	return h, nil
}
