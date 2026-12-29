// Package session erkennt angemeldete Nutzer (E12): Sitzungen mit einem
// Nutzernamen, aktiv oder getrennt (gesperrter Bildschirm, getrennte
// RDP-Sitzung). Sitzung 0 (Dienste) und der Anmeldebildschirm zählen nicht.
package session

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi = windows.NewLazySystemDLL("wtsapi32.dll")
	// WTSQuerySessionInformationW fehlt in x/sys.
	procQuery = wtsapi.NewProc("WTSQuerySessionInformationW")
)

const wtsUserName = 5 // WTS_INFO_CLASS WTSUserName

// LoggedOn liefert die Namen der angemeldeten Nutzer, ohne Doppelte nicht
// zusammenzufassen: Ein Nutzer mit zwei Sitzungen zählt zweimal.
func LoggedOn() ([]string, error) {
	_, users, err := list()
	return users, err
}

// IDs liefert die Nummern der Sitzungen mit angemeldetem Nutzer.
func IDs() ([]uint32, error) {
	ids, _, err := list()
	return ids, err
}

func list() (ids []uint32, users []string, err error) {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &count); err != nil {
		return nil, nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	sessions := unsafe.Slice(info, count)
	for _, s := range sessions {
		if s.SessionID == 0 || (s.State != windows.WTSActive && s.State != windows.WTSDisconnected) {
			continue
		}
		name, err := userName(s.SessionID)
		if err != nil || name == "" {
			continue
		}
		ids, users = append(ids, s.SessionID), append(users, name)
	}
	return ids, users, nil
}

func userName(id uint32) (string, error) {
	var buf *uint16
	var n uint32
	r, _, err := procQuery.Call(0, uintptr(id), wtsUserName, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return "", err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf), nil
}

// Count liefert die Zahl der Sitzungen mit angemeldetem Nutzer.
func Count() (int, error) {
	u, err := LoggedOn()
	return len(u), err
}
