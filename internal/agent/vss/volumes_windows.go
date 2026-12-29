//go:build windows

package vss

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows"
)

// List liefert die festen Volumes des PCs mit Dateisystem und
// Einhängepunkten. Volumes ohne lesbares Dateisystem (etwa gesperrt mit
// BitLocker) fehlen.
func List() ([]Volume, error) {
	buf := make([]uint16, windows.MAX_PATH)
	h, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil {
		return nil, err
	}
	defer windows.FindVolumeClose(h)
	var out []Volume
	for {
		name := windows.UTF16ToString(buf)
		if v, ok := describe(name); ok {
			out = append(out, v)
		}
		if err := windows.FindNextVolume(h, &buf[0], uint32(len(buf))); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return out, nil
			}
			return out, err
		}
	}
}

func describe(name string) (Volume, bool) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil || !strings.HasPrefix(name, `\\?\Volume{`) || !strings.HasSuffix(name, `}\`) {
		return Volume{}, false
	}
	if windows.GetDriveType(p) != windows.DRIVE_FIXED {
		return Volume{}, false
	}
	fs := make([]uint16, 64)
	if err := windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil {
		return Volume{}, false
	}
	v := Volume{Name: name, GUID: strings.ToLower(name[len(`\\?\Volume{`) : len(name)-2]), FS: windows.UTF16ToString(fs)}
	paths := make([]uint16, 1024)
	var need uint32
	if err := windows.GetVolumePathNamesForVolumeName(p, &paths[0], uint32(len(paths)), &need); err == nil {
		for _, s := range splitMulti(paths) {
			v.Paths = append(v.Paths, s)
			if v.Label == "" && len(s) == 3 && s[1] == ':' && s[2] == '\\' {
				v.Label = strings.ToUpper(s[:2])
			}
		}
	}
	return v, true
}

func splitMulti(b []uint16) []string {
	var out []string
	for start := 0; start < len(b); {
		end := start
		for end < len(b) && b[end] != 0 {
			end++
		}
		if end == start {
			break
		}
		out = append(out, windows.UTF16ToString(b[start:end]))
		start = end + 1
	}
	return out
}
