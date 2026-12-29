package restorejob

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// DiskFree liefert den freien Platz auf dem Laufwerk von path.
func DiskFree(path string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var free, total, all uint64
	err = windows.GetDiskFreeSpaceEx(p, &free, &total, &all)
	return free, err
}

// FixedVolume liefert zu "D:" die Wurzel "D:\", wenn es hier ein festes
// Laufwerk ist. Ein USB-Stick mit demselben Buchstaben zählt nicht.
func FixedVolume(label string) (string, bool) {
	if len(label) != 2 || label[1] != ':' || (label[0]|0x20) < 'a' || (label[0]|0x20) > 'z' {
		return "", false
	}
	root := label + `\`
	p, err := windows.UTF16PtrFromString(root)
	return root, err == nil && windows.GetDriveType(p) == windows.DRIVE_FIXED
}

// fileBasicInfo ist FILE_BASIC_INFO; Zeiten von 0 ändern nichts.
type fileBasicInfo struct {
	Creation, Access, Write, Change int64
	Attributes                      uint32
	_                               uint32
}

// Stamp setzt Änderungszeit und die Attribute versteckt und System. Den
// Schreibschutz setzt es nicht: Er verhinderte das Aufräumen der
// angefangenen Datei.
func Stamp(f *os.File, e manifest.Entry) error {
	info := fileBasicInfo{Attributes: e.Attr&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM) | windows.FILE_ATTRIBUTE_ARCHIVE}
	if e.ModTime != 0 {
		ft := windows.NsecToFiletime(e.ModTime)
		info.Write = int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
	}
	return windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileBasicInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
}
