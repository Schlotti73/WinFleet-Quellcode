package awake

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procPowerInfo = windows.NewLazySystemDLL("powrprof.dll").NewProc("CallNtPowerInformation")

const systemExecutionState = 16 // POWER_INFORMATION_LEVEL

// executionState liest den Zustand des ganzen Systems: Er enthält
// ES_SYSTEM_REQUIRED, solange irgendein Thread ihn verlangt.
func executionState(t *testing.T) uint32 {
	t.Helper()
	var state uint32
	r, _, _ := procPowerInfo.Call(systemExecutionState, 0, 0, uintptr(unsafe.Pointer(&state)), unsafe.Sizeof(state))
	if r != 0 {
		t.Skipf("CallNtPowerInformation: NTSTATUS 0x%x", r)
	}
	return state
}

func TestHoldAndRelease(t *testing.T) {
	if executionState(t)&esSystemRequired != 0 {
		t.Skip("ein anderes Programm hält den PC schon wach")
	}
	release, err := Hold()
	if err != nil {
		t.Fatal(err)
	}
	if executionState(t)&esSystemRequired == 0 {
		t.Fatal("ES_SYSTEM_REQUIRED fehlt während Hold")
	}
	release()
	release() // doppelt schadet nicht
	// Die Goroutine setzt den Zustand nach dem Schließen zurück; kurz warten.
	for i := 0; i < 100 && executionState(t)&esSystemRequired != 0; i++ {
		windows.SleepEx(10, false)
	}
	if executionState(t)&esSystemRequired != 0 {
		t.Fatal("ES_SYSTEM_REQUIRED nach der Freigabe noch gesetzt")
	}
}
