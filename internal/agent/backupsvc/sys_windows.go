//go:build windows

package backupsvc

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procPowerStatus   = kernel32.NewProc("GetSystemPowerStatus")
	procThreadPrio    = kernel32.NewProc("SetThreadPriority")
	iphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procConnectivity  = iphlpapi.NewProc("GetNetworkConnectivityHint")
	errNoConnectivity = windows.ERROR_PROC_NOT_FOUND
)

type powerStatus struct {
	ACLineStatus        uint8
	BatteryFlag         uint8
	BatteryLifePercent  uint8
	SystemStatusFlag    uint8
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

// OnBattery meldet Akkubetrieb (I14). Ohne Akku oder unbekannt: nein.
func OnBattery() (bool, error) {
	if err := procPowerStatus.Find(); err != nil {
		return false, err
	}
	var ps powerStatus
	if r, _, err := syscall.SyscallN(procPowerStatus.Addr(), uintptr(unsafe.Pointer(&ps))); r == 0 {
		return false, err
	}
	return ps.ACLineStatus == 0, nil
}

// connectivityHint ist NL_NETWORK_CONNECTIVITY_HINT.
type connectivityHint struct {
	Level                int32
	Cost                 int32
	ApproachingDataLimit uint8
	OverDataLimit        uint8
	Roaming              uint8
}

// Kosten nach NL_NETWORK_CONNECTIVITY_COST_HINT.
const (
	costUnknown      = 0
	costUnrestricted = 1
	costFixed        = 2
	costVariable     = 3
)

// Metered meldet eine getaktete Verbindung (I14): Kosten fest oder variabel,
// Roaming oder über dem Datenlimit. Unbekannt heißt nein.
func Metered() (bool, error) {
	if err := procConnectivity.Find(); err != nil {
		return false, errNoConnectivity
	}
	var h connectivityHint
	if r, _, _ := syscall.SyscallN(procConnectivity.Addr(), uintptr(unsafe.Pointer(&h))); r != 0 {
		return false, windows.Errno(r)
	}
	return h.Cost == costFixed || h.Cost == costVariable || h.Roaming != 0 || h.OverDataLimit != 0, nil
}

const (
	threadModeBackgroundBegin = 0x00010000
	threadModeBackgroundEnd   = 0x00020000
)

// Background führt f auf einem Thread im Hintergrundmodus aus: niedrige
// CPU- und I/O-Priorität. Der Thread bleibt gebunden und endet mit der
// Goroutine.
func Background(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		h := windows.CurrentThread()
		if procThreadPrio.Find() == nil {
			procThreadPrio.Call(uintptr(h), threadModeBackgroundBegin)
			defer procThreadPrio.Call(uintptr(h), threadModeBackgroundEnd)
		}
		f()
	}()
	<-done
}
