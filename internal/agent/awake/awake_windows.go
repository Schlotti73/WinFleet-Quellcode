package awake

import (
	"fmt"
	"runtime"
	"sync"

	"golang.org/x/sys/windows"
)

// SetThreadExecutionState fehlt in x/sys.
var procSetState = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadExecutionState")

const (
	esSystemRequired = 0x00000001
	esContinuous     = 0x80000000
)

func setState(flags uint32) error {
	if err := procSetState.Find(); err != nil {
		return err
	}
	// Rückgabe 0 heißt Fehler, sonst der vorige Zustand.
	r, _, err := procSetState.Call(uintptr(flags))
	if r == 0 {
		return fmt.Errorf("SetThreadExecutionState: %w", err)
	}
	return nil
}

// hold: Der Zustand gilt je Thread, und Go verschiebt Goroutinen zwischen
// Threads. Deshalb setzt ihn eine eigene Goroutine auf einem fest
// gebundenen Thread und wartet auf die Freigabe. Sie löst die Bindung nie;
// so endet der Thread mit der Goroutine, und Windows hebt den Zustand
// auch dann auf, wenn das Zurücksetzen scheitern sollte.
func hold() (func(), error) {
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := setState(esContinuous | esSystemRequired); err != nil {
			result <- err
			return
		}
		result <- nil
		<-done
		_ = setState(esContinuous)
	}()
	if err := <-result; err != nil {
		return func() {}, err
	}
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }, nil
}
