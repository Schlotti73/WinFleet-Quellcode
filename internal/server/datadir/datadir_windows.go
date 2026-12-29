// Package datadir schützt den Datenordner des Servers. Er enthält den
// CA-Schlüssel, den TOTP-Schlüssel und die Datenbank: Wer ihn lesen kann,
// kann ein Serverzertifikat ausstellen, dem alle Agents vertrauen; wer ihn
// beschreiben kann, legt Aufträge an allen Anmeldungen vorbei an.
//
// Unter Windows erbt ein neuer Ordner die Rechte seines Elternordners. Unter
// C:\ dürfen authentifizierte Benutzer in Unterordnern ändern, unter
// ProgramData lesen. Deshalb setzt der Server bei jedem Start eine
// geschützte DACL und prüft danach alles darunter.
package datadir

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"unsafe"

	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"golang.org/x/sys/windows"
)

// ErrInsecure heißt: Jemand anderes als SYSTEM, Administratoren und das
// Konto des Servers hat Zugriff.
var ErrInsecure = errors.New("Datenordner nicht geschützt")

// Protect legt dir an, falls nötig, und lässt nur SYSTEM, die
// Administratoren und das Konto zu, unter dem der Server läuft. Vorhandene
// Dateien bekommen die Rechte über die Vererbung. Danach prüft Protect den
// ganzen Ordner, auch auf Leserechte, denn schon Lesen verrät den
// CA-Schlüssel.
func Protect(dir string) error {
	self, err := currentUser()
	if err != nil {
		return err
	}
	allowed := []*windows.SID{sid(windows.WinLocalSystemSid), sid(windows.WinBuiltinAdministratorsSid), self}
	p := secure.Policy{
		SDDL:    fmt.Sprintf("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)", self),
		Writers: allowed,
	}
	if err := p.EnsureDir(dir); err != nil {
		return fmt.Errorf("Rechte des Datenordners %s setzen (Server als Administrator, als SYSTEM oder mit dem Konto starten, dem der Ordner gehört): %w", dir, err)
	}
	return check(dir, allowed)
}

func check(root string, allowed []*windows.SID) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		// Im Repository kommen und gehen Packs, während die Prüfung läuft. Was
		// verschwunden ist, hat keine Rechte mehr.
		gone := func(err error) bool { return path != root && errors.Is(err, fs.ErrNotExist) }
		if gone(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("%w: %s ist ein Link", ErrInsecure, path)
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if gone(err) {
			return nil
		}
		if err != nil {
			return err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		if dacl == nil {
			return fmt.Errorf("%w: %s hat keine DACL (Vollzugriff für alle)", ErrInsecure, path)
		}
		for i := range uint32(dacl.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				return err
			}
			switch {
			case ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE:
				continue
			case ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE:
				return fmt.Errorf("%w: %s hat ACE-Typ %d", ErrInsecure, path, ace.Header.AceType)
			case ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0:
				continue
			}
			s := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !contains(allowed, s) {
				return fmt.Errorf("%w: %s gibt %s Zugriff (Maske %#x); den Eintrag entfernen", ErrInsecure, path, s, ace.Mask)
			}
		}
		return nil
	})
}

func contains(list []*windows.SID, s *windows.SID) bool {
	for _, a := range list {
		if a.Equals(s) {
			return true
		}
	}
	return false
}

func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid.Copy()
}

func sid(t windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	s, err := windows.CreateWellKnownSid(t)
	if err != nil {
		panic(err)
	}
	return s
}
