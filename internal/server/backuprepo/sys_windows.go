package backuprepo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func setHidden(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	want := uint32(windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM)
	if attrs&want == want {
		return nil
	}
	return windows.SetFileAttributes(p, attrs&^windows.FILE_ATTRIBUTE_NORMAL|want)
}

func clearAttrs(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL)
}

// isHidden ist für Tests.
func isHidden(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p)
	want := uint32(windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM)
	return err == nil && attrs&want == want
}

// existingDir liefert path selbst oder den nächsten vorhandenen Ordner
// darüber.
func existingDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	for {
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			return abs, nil
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", fmt.Errorf("kein vorhandener Ordner für %s", path)
		}
		abs = parent
	}
}

// VolumeID liefert die Volume-GUID des Volumes, auf dem path liegt
// (\\?\Volume{…}\). Laufwerksbuchstaben können wechseln, die GUID nicht.
func VolumeID(path string) (string, error) {
	dir, err := existingDir(path)
	if err != nil {
		return "", err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	mount := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(p, &mount[0], uint32(len(mount))); err != nil {
		return "", fmt.Errorf("Volume von %s: %w", path, err)
	}
	guid := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(&mount[0], &guid[0], uint32(len(guid))); err != nil {
		// Netzlaufwerke haben keine Volume-GUID; dann zählt der Pfad der
		// Freigabe.
		return strings.ToLower(windows.UTF16ToString(mount)), nil
	}
	return strings.ToLower(windows.UTF16ToString(guid)), nil
}

// DiskSpace liefert freien und gesamten Platz des Volumes von path.
func DiskSpace(path string) (free, total uint64, err error) {
	dir, err := existingDir(path)
	if err != nil {
		return 0, 0, err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0, err
	}
	var avail, tot, totFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &tot, &totFree); err != nil {
		return 0, 0, err
	}
	return avail, tot, nil
}

// volumePath liefert die Volume-GUID (Kleinbuchstaben, ohne Klammern) und
// den Pfad von dir ab der Wurzel des Volumes (\ für die Wurzel), wie die
// Sicherungs-Policy Markierungen nennt. Netzlaufwerke haben keine GUID.
func volumePath(dir string) (guid, rel string, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", err
	}
	// Der Agent sieht im Snapshot den echten Ort, nicht den über eine
	// Junction.
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	p, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return "", "", err
	}
	mount := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(p, &mount[0], uint32(len(mount))); err != nil {
		return "", "", err
	}
	name := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(&mount[0], &name[0], uint32(len(name))); err != nil {
		return "", "", err
	}
	v := strings.ToLower(windows.UTF16ToString(name))
	if !strings.HasPrefix(v, `\\?\volume{`) || !strings.HasSuffix(v, `}\`) {
		return "", "", fmt.Errorf("unerwarteter Volume-Name %s", v)
	}
	guid = v[len(`\\?\volume{`) : len(v)-2]
	root := windows.UTF16ToString(mount)
	if len(abs) < len(root) || !strings.EqualFold(abs[:len(root)], root) {
		if strings.EqualFold(abs+`\`, root) {
			return guid, `\`, nil
		}
		return "", "", fmt.Errorf("%s liegt nicht unter %s", abs, root)
	}
	rel = `\` + strings.TrimRight(abs[len(root):], `\`)
	return guid, rel, nil
}
