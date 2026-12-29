//go:build windows

package backupjob

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinFS liest über die Windows-API: Ordner mit FileIdBothDirectoryInfo
// (Attribute, Kennung des Reparse-Points und Dateinummer in einem Aufruf),
// Dateien mit Backup-Semantik, damit SYSTEM mit SeBackupPrivilege auch
// Dateien mit enger ACL lesen kann.
type WinFS struct{}

// Aufbau von FILE_ID_BOTH_DIR_INFO.
const (
	fidNext      = 0
	fidWrite     = 24
	fidEOF       = 40
	fidAttr      = 56
	fidNameLen   = 60
	fidEaSize    = 64 // bei Reparse-Points die Kennung
	fidFileID    = 96
	fidName      = 104
	fileListDir  = 0x0001
	dirBufSize   = 64 << 10
	unixEpochFT  = 116444736000000000
	shareAll     = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	errNoMoreFil = windows.ERROR_NO_MORE_FILES
)

func (WinFS) ReadDir(path string) ([]Entry, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, fileListDir, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, dirBufSize)
	var out []Entry
	for {
		err := windows.GetFileInformationByHandleEx(h, windows.FileIdBothDirectoryInfo, &buf[0], uint32(len(buf)))
		if errors.Is(err, errNoMoreFil) {
			return out, nil
		}
		if err != nil {
			return out, &os.PathError{Op: "readdir", Path: path, Err: err}
		}
		for off := 0; ; {
			rec := buf[off:]
			nameLen := int(binary.LittleEndian.Uint32(rec[fidNameLen:]))
			if fidName+nameLen > len(rec) {
				return out, fmt.Errorf("%s: Ordnereintrag abgeschnitten", path)
			}
			u := make([]uint16, nameLen/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(rec[fidName+2*i:])
			}
			name, bad := decodeName(u)
			if name != "." && name != ".." {
				e := Entry{
					Name:    name,
					BadName: bad,
					Attr:    binary.LittleEndian.Uint32(rec[fidAttr:]),
					Size:    int64(binary.LittleEndian.Uint64(rec[fidEOF:])),
					ModTime: ftToUnix(int64(binary.LittleEndian.Uint64(rec[fidWrite:]))),
					FileID:  binary.LittleEndian.Uint64(rec[fidFileID:]),
				}
				if e.Attr&AttrReparsePoint != 0 {
					e.Tag = binary.LittleEndian.Uint32(rec[fidEaSize:])
				}
				out = append(out, e)
			}
			next := int(binary.LittleEndian.Uint32(rec[fidNext:]))
			if next == 0 {
				break
			}
			off += next
		}
	}
}

func ftToUnix(ft int64) int64 {
	if ft == 0 {
		return 0
	}
	return (ft - unixEpochFT) * 100
}

// decodeName wandelt UTF-16 in UTF-8. Einzelne Surrogates kann UTF-8 nicht
// darstellen; der Name ist dann ungültig, und die Ersatzform nennt sie als
// \uXXXX.
func decodeName(u []uint16) (string, bool) {
	bad := false
	for i := 0; i < len(u); i++ {
		switch c := u[i]; {
		case c >= 0xD800 && c < 0xDC00:
			if i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] < 0xE000 {
				i++
				continue
			}
			bad = true
		case c >= 0xDC00 && c < 0xE000:
			bad = true
		}
	}
	if !bad {
		return string(utf16.Decode(u)), false
	}
	var b strings.Builder
	for i := 0; i < len(u); i++ {
		c := u[i]
		if c >= 0xD800 && c < 0xDC00 && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] < 0xE000 {
			b.WriteString(string(utf16.Decode(u[i : i+2])))
			i++
			continue
		}
		if c >= 0xD800 && c < 0xE000 {
			fmt.Fprintf(&b, `\u%04X`, c)
			continue
		}
		b.WriteRune(rune(c))
	}
	return b.String(), true
}

func (WinFS) Open(path string) (io.ReadCloser, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func (WinFS) Readlink(path string) (string, error) { return os.Readlink(path) }

// ExposePlaceholders lässt den Prozess Cloud-Platzhalter als solche sehen
// (PHCM_EXPOSE_PLACEHOLDERS). Sonst verbirgt Windows Reparse-Bit und
// Kennung, und ein Platzhalter sieht aus wie eine gewöhnliche Datei.
func ExposePlaceholders() error {
	const phcmExpose = 2
	p := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlSetProcessPlaceholderCompatibilityMode")
	if err := p.Find(); err != nil {
		return err
	}
	r, _, _ := p.Call(phcmExpose)
	if int8(r) < 0 {
		return fmt.Errorf("RtlSetProcessPlaceholderCompatibilityMode: %d", int8(r))
	}
	return nil
}

// EnableBackupPrivilege schaltet SeBackupPrivilege für den Prozess ein.
// SYSTEM hat das Recht, es ist aber zunächst aus.
func EnableBackupPrivilege() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	name, _ := windows.UTF16PtrFromString("SeBackupPrivilege")
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil); err != nil {
		return err
	}
	if windows.GetLastError() == windows.ERROR_NOT_ALL_ASSIGNED {
		return errors.New("SeBackupPrivilege fehlt (nicht als SYSTEM oder Administrator)")
	}
	return nil
}
