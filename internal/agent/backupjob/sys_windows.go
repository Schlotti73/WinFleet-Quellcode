//go:build windows

package backupjob

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const backupRestoreKey = `SYSTEM\CurrentControlSet\Control\BackupRestore`

// ReadMS liest beide Listen von Microsoft. Fehlt ein Schlüssel, ist die
// Liste leer.
func ReadMS() ([]MSItem, error) {
	var out []MSItem
	for _, list := range []string{ListNotToBackup, ListNotToSnapshot} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, backupRestoreKey+`\`+list, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		names, err := k.ReadValueNames(0)
		if err != nil {
			k.Close()
			return nil, err
		}
		for _, n := range names {
			if vs, _, err := k.GetStringsValue(n); err == nil {
				for _, v := range vs {
					if v = strings.TrimSpace(v); v != "" {
						out = append(out, MSItem{List: list, Value: n, Text: v})
					}
				}
				continue
			}
			if v, _, err := k.GetStringValue(n); err == nil && strings.TrimSpace(v) != "" {
				out = append(out, MSItem{List: list, Value: n, Text: strings.TrimSpace(v)})
			}
		}
		k.Close()
	}
	return out, nil
}

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// ReadProfiles liest die Profile der Nutzer (SIDs S-1-5-21-…) aus der
// Registry. Die Profile von SYSTEM und den Diensten zählen nicht.
func ReadProfiles() ([]Profile, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	sids, err := k.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, sid := range sids {
		if !strings.HasPrefix(sid, "S-1-5-21-") {
			continue
		}
		sk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		p, _, err := sk.GetStringValue("ProfileImagePath")
		sk.Close()
		if err != nil {
			continue
		}
		if ex, err := registry.ExpandString(p); err == nil {
			p = ex
		}
		if pr, ok := ParseProfile(p); ok {
			out = append(out, pr)
		}
	}
	return out, nil
}

// ProfileFolders nennt die Ordner der Profile unter \Users im Laufwerk von
// Windows, für den Restore an den alten Ort.
func ProfileFolders() ([]string, error) {
	list, err := ReadProfiles()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range list {
		if p.Drive == SystemDrive() && len(p.Dir) == 2 && strings.EqualFold(p.Dir[0], "Users") {
			out = append(out, p.Dir[1])
		}
	}
	return out, nil
}

// SystemDrive ist das Laufwerk von Windows.
func SystemDrive() byte {
	if s := os.Getenv("SystemDrive"); len(s) >= 1 && isLetter(s[0]) {
		return upper(s[0])
	}
	return 'C'
}
