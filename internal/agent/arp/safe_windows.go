package arp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Guard prüft, ob nur Vertrauenswürdige einen Deinstaller ändern können. Er
// läuft als SYSTEM: Könnte ein normaler Nutzer Datei, Ordner oder den
// Eintrag in der Registry ändern, bekäme er damit volle Rechte.
type Guard struct{ Trusted []*windows.SID }

// SystemGuard vertraut SYSTEM, Administratoren und TrustedInstaller.
func SystemGuard() Guard {
	var g Guard
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"} {
		g.Trusted = append(g.Trusted, mustSID(s))
	}
	return g
}

const (
	deleteChild = 0x40 // FILE_DELETE_CHILD
	takeOver    = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

	// Datei: Inhalt ändern, löschen, Rechte umstellen.
	fileMask = takeOver | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.GENERIC_WRITE
	// Ordner der Datei: auch nichts daneben ablegen, etwa eine DLL.
	dirMask = fileMask | deleteChild
	// Ordner darüber: Austauschen des nächsten verhindern. Neue Ordner darf
	// dort jeder anlegen, wie in C:\.
	parentMask = takeOver | deleteChild
	// Wurzel eines Laufwerks: löschen lässt sie sich nicht.
	rootMask = parentMask &^ windows.DELETE
	// Registry-Schlüssel. KEY_CREATE_LINK fehlt bewusst: Windows Installer
	// gibt es bei jedem MSI-Eintrag allen, und ohne KEY_SET_VALUE oder
	// KEY_CREATE_SUB_KEY ändert es an einem vorhandenen Schlüssel nichts.
	keyMask = takeOver | windows.KEY_SET_VALUE | windows.KEY_CREATE_SUB_KEY | windows.GENERIC_WRITE
)

// terminalUser ist die Gruppe TERMINAL SERVER USER. Sie darf ab Werk unter
// Uninstall schreiben, aber Windows nimmt nur dann jemanden in sie auf, wenn
// TSUserEnabled eingeschaltet ist (gelockerte Rechte auf Terminalservern).
var terminalUser = mustSID("S-1-5-13")

func mustSID(s string) *windows.SID {
	sid, err := windows.StringToSid(s)
	if err != nil {
		panic(err)
	}
	return sid
}

// terminalUsersPossible meldet, ob die Gruppe Mitglieder haben kann; im
// Zweifel ja.
func terminalUsersPossible() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, registry.QUERY_VALUE)
	if err != nil {
		return !errors.Is(err, registry.ErrNotExist)
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("TSUserEnabled")
	if errors.Is(err, registry.ErrNotExist) {
		return false
	}
	return err != nil || v != 0
}

func (g Guard) trusted(s *windows.SID) bool {
	for _, t := range g.Trusted {
		if t.Equals(s) {
			return true
		}
	}
	return false
}

func (g Guard) check(sd *windows.SECURITY_DESCRIPTOR, mask uint32, what string) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !g.trusted(owner) {
		return fmt.Errorf("%s gehört keinem Administrator", what)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s erlaubt allen alles", what)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s hat Rechte mit Bedingungen, die der Agent nicht prüfen kann", what)
		}
		if uint32(ace.Mask)&mask != 0 && !g.trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return fmt.Errorf("%s ist für andere als Administratoren änderbar", what)
		}
	}
	return nil
}

const secInfo = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// Path prüft eine Datei oder einen Ordner und alle Ordner darüber.
// Verknüpfungen auf dem Weg gelten als Abweichung.
func (g Guard) Path(path string) error {
	if !localPath(path) || !fixedDrive(path) {
		return fmt.Errorf("%s liegt nicht auf einem festen Laufwerk", path)
	}
	mask := uint32(fileMask)
	for p, depth := filepath.Clean(path), 0; ; p, depth = filepath.Dir(p), depth+1 {
		root := filepath.Dir(p) == p
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%s ist eine Verknüpfung", p)
		}
		switch {
		case root:
			mask = rootMask
		case depth == 0 && fi.IsDir(), depth == 1:
			mask = dirMask
		case depth > 1:
			mask = parentMask
		}
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, secInfo)
		if err != nil {
			return err
		}
		if err := g.check(sd, mask, p); err != nil {
			return err
		}
		if root {
			return nil
		}
	}
}

// Safe erfüllt Software.Safe.
func (g Guard) Safe(e Entry, paths []string) error {
	view, _, ok := protocol.SplitSoftwareEntry(e.ID)
	if !ok {
		return errors.New("Kennung ungültig")
	}
	k, _, err := openEntry(e.ID)
	if err != nil {
		return err
	}
	defer k.Close()
	parent, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.READ|viewFlag(view))
	if err != nil {
		return err
	}
	defer parent.Close()
	keys := g
	if !terminalUsersPossible() {
		keys.Trusted = append(slices.Clone(g.Trusted), terminalUser)
	}
	for _, h := range []registry.Key{k, parent} {
		sd, err := windows.GetSecurityInfo(windows.Handle(h), windows.SE_REGISTRY_KEY, secInfo)
		if err != nil {
			return err
		}
		if err := keys.check(sd, keyMask, "Der Eintrag in der Registry"); err != nil {
			return err
		}
	}
	for _, p := range paths {
		if err := g.Path(p); err != nil {
			return err
		}
		if strings.EqualFold(filepath.Ext(p), ".exe") {
			if err := g.companions(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// Endungen, die ein Deinstaller aus seinem Ordner lädt oder ausführt.
var companionExt = map[string]bool{".dll": true, ".exe": true, ".msi": true, ".ini": true, ".inf": true, ".bat": true, ".cmd": true,
	".vbs": true, ".js": true, ".ps1": true, ".manifest": true, ".config": true, ".local": true}

// companions prüft, was der Deinstaller neben sich findet: Eine vorhandene
// DLL kann lockerere Rechte haben als ihr Ordner und liefe dann als SYSTEM
// mit. Dazu gehören Dateien gleichen Namens (Inno Setup: unins000.dat).
func (g Guard) companions(exe string) error {
	dir := filepath.Dir(exe)
	list, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(exe), filepath.Ext(exe)))
	for _, d := range list {
		name := strings.ToLower(d.Name())
		ext := filepath.Ext(name)
		if !companionExt[ext] && strings.TrimSuffix(name, ext) != base {
			continue
		}
		p, mask := filepath.Join(dir, d.Name()), uint32(fileMask)
		if d.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%s ist eine Verknüpfung", p)
		}
		if d.IsDir() {
			mask = dirMask // etwa u.exe.local, daraus lädt Windows DLLs
		}
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, secInfo)
		if err != nil {
			return err
		}
		if err := g.check(sd, mask, p); err != nil {
			return err
		}
	}
	return nil
}

func fixedDrive(path string) bool {
	p, err := windows.UTF16PtrFromString(path[:2] + `\`)
	return err == nil && windows.GetDriveType(p) == windows.DRIVE_FIXED
}

// Folder erfüllt Software.Folder: nur ein Ordner, der einem Programm allein
// gehören kann, ohne Verknüpfung auf dem Weg dorthin.
func Folder(path string) (string, bool) {
	path = strings.TrimSpace(strings.Trim(strings.TrimSpace(path), `"`))
	path = strings.TrimRight(path, `\`)
	if !localPath(path) || !fixedDrive(path) {
		return "", false
	}
	path = longPath(path)
	if excludedFolder(path) {
		return "", false
	}
	for p := path; filepath.Dir(p) != p; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", false
		}
	}
	return path, true
}

// longPath löst kurze Namen wie PROGRA~1 auf, sonst griffen die Sperren
// nicht.
func longPath(path string) string {
	in, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return path
	}
	return windows.UTF16ToString(buf[:n])
}

// excludedFolder: Windows mit allem darin und Sammelordner, die nie einem
// Programm allein gehören.
func excludedFolder(path string) bool {
	parts := strings.Split(strings.ToLower(path), `\`)[1:]
	switch parts[0] {
	case "windows", "$recycle.bin", "system volume information":
		return true
	case "program files", "program files (x86)":
		return len(parts) == 1 || len(parts) == 2 && (parts[1] == "common files" || parts[1] == "windowsapps")
	case "programdata":
		return len(parts) == 1 || len(parts) == 2 && (parts[1] == "microsoft" || parts[1] == "package cache")
	case "users":
		// Profile und die Sammelordner darin.
		return len(parts) <= 2 || len(parts) <= 5 && parts[2] == "appdata" && (len(parts) < 5 || parts[4] == "programs")
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		root = strings.ToLower(root)
		return strings.ToLower(path) == root || strings.HasPrefix(strings.ToLower(path), root+`\`)
	}
	return false
}
