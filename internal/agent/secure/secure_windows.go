// Package secure schützt die Ablage des Agents: Ordnerrechte nur für SYSTEM
// und Administratoren, ohne Vererbung, und DPAPI im Maschinenkontext für den
// privaten Schlüssel.
//
// ProgramData ist für Benutzer teilweise beschreibbar. Deshalb setzt der
// Agent die Rechte beim Anlegen explizit und prüft sie vor jedem Lauf erneut.
package secure

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Policy legt fest, wer in der Ablage schreiben darf.
type Policy struct {
	// SDDL ist die DACL für neue Ordner, geschützt (P) und vererbend.
	SDDL string
	// SetOwner setzt beim Anlegen die Administratoren als Besitzer. Braucht
	// erhöhte Rechte.
	SetOwner bool
	// Writers sind die SIDs, denen Schreibrechte erlaubt sind.
	Writers []*windows.SID
}

// Strict ist die Richtlinie des Dienstes: Vollzugriff nur für SYSTEM und
// Administratoren, keine Leserechte für Benutzer.
func Strict() Policy {
	return Policy{
		SDDL:     "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		SetOwner: true,
		Writers:  []*windows.SID{wellKnown(windows.WinLocalSystemSid), wellKnown(windows.WinBuiltinAdministratorsSid)},
	}
}

// ForCurrentUser ergänzt die strenge Richtlinie um den aktuellen Nutzer. Nur
// für Tests und den Konsolenmodus ohne erhöhte Rechte.
func ForCurrentUser() (Policy, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return Policy{}, err
	}
	sid, err := u.User.Sid.Copy()
	if err != nil {
		return Policy{}, err
	}
	p := Strict()
	p.SDDL = fmt.Sprintf("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)", sid.String())
	p.SetOwner = false
	p.Writers = append(p.Writers, sid)
	return p, nil
}

func wellKnown(t windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	s, err := windows.CreateWellKnownSid(t)
	if err != nil {
		panic(err)
	}
	return s
}

// EnsureDir legt den Ordner an (falls nötig) und setzt seine Rechte. Bereits
// vorhandene Ordner bekommen die Rechte neu, damit ein vorher angelegter
// Ordner mit geerbten Rechten nicht durchrutscht.
func (p Policy) EnsureDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(p.SDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	if p.SetOwner {
		owner, _, err = sd.Owner()
		if err != nil {
			return err
		}
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	// SetNamedSecurityInfo gibt die Rechte auch an vorhandene Kinder weiter.
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}

// ClaimDir legt einen Ordner außerhalb der Ablage geschützt an oder prüft
// einen vorhandenen, etwa C:\WinFleet-Wiederherstellung. In C:\ darf jeder
// angemeldete Nutzer Ordner anlegen; ein vorbereiteter Ordner oder eine
// Verbindung lenkte SYSTEM sonst an fremde Orte. Die Rechte eines fremden
// Ordners stellt ClaimDir nicht um, denn sein Inhalt bliebe fremd.
func (p Policy) ClaimDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString(p.SDDL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	// Die Rechte gelten schon beim Anlegen, es gibt keine Lücke davor.
	if err := windows.CreateDirectory(name, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%w: %s ist kein gewöhnlicher Ordner", ErrInsecure, path)
	}
	return p.Check(path, true)
}

// AdoptFile gibt einer Datei, die ein Administrator in der Ablage angelegt
// hat (etwa restore-allow), den Besitzer der Ablage und prüft sie danach
// wie CheckTree. Je nach Richtlinie gehört sie sonst dem Konto selbst, und
// CheckTree hielte jeden Lauf an. Gelingt es nicht, ist die Datei gelöscht.
func (p Policy) AdoptFile(path string) error {
	if p.SetOwner {
		sd, err := windows.SecurityDescriptorFromString(p.SDDL)
		if err == nil {
			var owner *windows.SID
			if owner, _, err = sd.Owner(); err == nil {
				err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
			}
		}
		if err != nil {
			os.Remove(path)
			return fmt.Errorf("Besitzer von %s nicht gesetzt, Datei entfernt: %w", path, err)
		}
	}
	if err := p.Check(path, false); err != nil {
		os.Remove(path)
		return fmt.Errorf("Datei entfernt: %w", err)
	}
	return nil
}

const fileDeleteChild = 0x40 // FILE_DELETE_CHILD, fehlt in x/sys

// Schreibende Rechte. Wer eines davon hat, kann Inhalte ändern, ersetzen
// oder die Rechte selbst umstellen.
const writeMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | fileDeleteChild | windows.DELETE | windows.WRITE_DAC |
	windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

// ErrInsecure heißt: Rechte weichen ab. Der Agent führt dann nichts aus.
var ErrInsecure = errors.New("Rechte der Ablage weichen ab")

// Check prüft einen Ordner oder eine Datei: Besitzer ist SYSTEM,
// Administratoren oder ein erlaubter Schreiber, und kein anderer hat
// Schreibrechte. Mit root muss die DACL geschützt sein, damit nichts aus
// ProgramData vererbt wird; darunter dürfen Einträge von der Wurzel erben.
func (p Policy) Check(path string, root bool) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !p.isWriter(owner) {
		return fmt.Errorf("%w: %s gehört %s", ErrInsecure, path, owner)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return err
	}
	if root && ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%w: %s erbt Rechte", ErrInsecure, path)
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
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			// Verweigernde Einträge schaden nicht. Andere erlaubende Typen
			// (Objekt- oder Callback-ACEs) kommen bei Dateien nicht vor und
			// gelten als Abweichung.
			if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
				continue
			}
			return fmt.Errorf("%w: %s hat ACE-Typ %d", ErrInsecure, path, ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			// Gilt nur für künftige Kinder; die werden selbst geprüft.
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if uint32(ace.Mask)&uint32(writeMask) != 0 && !p.isWriter(sid) {
			return fmt.Errorf("%w: %s gibt %s Schreibrechte", ErrInsecure, path, sid)
		}
	}
	return nil
}

// CheckTree prüft root und alles darunter. Symbolische Links und
// Verbindungspunkte gelten als Abweichung, weil sie aus der Ablage
// herausführen könnten.
func (p Policy) CheckTree(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
			return fmt.Errorf("%w: %s ist ein Link", ErrInsecure, path)
		}
		return p.Check(path, path == root)
	})
}

func (p Policy) isWriter(s *windows.SID) bool {
	for _, w := range p.Writers {
		if w.Equals(s) {
			return true
		}
	}
	return false
}

// Entropie für DPAPI. Sie ist kein Geheimnis, verhindert aber, dass andere
// Programme mit DPAPI-Daten des Rechners zufällig unsere Daten entschlüsseln.
// Der alte Name aus der Zeit als winupd bleibt bewusst (.docs/Umbenennung-WinFleet.md,
// Abschnitt 2).
// Mit anderer Entropie ließe sich ein gespeicherter Agent-Schlüssel nicht mehr entschlüsseln.
var entropy = []byte("winupd agent key v1")

// Protect verschlüsselt Daten mit DPAPI im Maschinenkontext. Eine Kopie der
// Datei taugt auf einem anderen Rechner nichts.
func Protect(plain []byte) ([]byte, error) {
	in := blob(plain)
	ent := blob(entropy)
	var out windows.DataBlob
	if err := windows.CryptProtectData(in, nil, ent, 0, nil,
		windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

// Unprotect entschlüsselt mit Protect geschützte Daten.
func Unprotect(sealed []byte) ([]byte, error) {
	in := blob(sealed)
	ent := blob(entropy)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(in, nil, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(b *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	out := make([]byte, b.Size)
	copy(out, unsafe.Slice(b.Data, b.Size))
	return out
}

// DPAPI erfüllt client.KeyProtector.
type DPAPI struct{}

func (DPAPI) Protect(b []byte) ([]byte, error)   { return Protect(b) }
func (DPAPI) Unprotect(b []byte) ([]byte, error) { return Unprotect(b) }
