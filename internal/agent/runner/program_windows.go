package runner

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Program ist ein fremdes Programm in einem eigenen Job Object, etwa ein
// Deinstaller (E40). Bis Close hält es den Runner, damit kein Skript
// dazwischen TEMP leert.
type Program struct {
	job, ph windows.Handle
	done    chan struct{}
	release func()
	once    sync.Once
}

// StartProgram startet exe mit den Argumenten args, wie sie dastehen. Ob exe
// vertrauenswürdig ist, hat der Aufrufer geprüft. Umgebung und TEMP sind
// dieselben wie bei den Skripten, das Arbeitsverzeichnis ist System32, damit
// der Deinstaller seinen eigenen Ordner löschen kann.
func (r *Runner) StartProgram(exe, args string) (*Program, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	if exe == "msiexec.exe" {
		exe = filepath.Join(sys, exe)
	}
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("%s ist kein vollständiger Pfad", exe)
	}
	r.mu.Lock()
	r.clearTemp()
	for _, dir := range r.Protected {
		if err := r.Checker.CheckTree(dir); err != nil {
			r.mu.Unlock()
			return nil, fmt.Errorf("%w: %v", ErrIntegrity, err)
		}
	}
	line := `"` + exe + `"`
	if args != "" {
		line += " " + args
	}
	cmd := &exec.Cmd{Path: exe, Dir: sys, Env: r.programEnv(), SysProcAttr: &syscall.SysProcAttr{CmdLine: line}}
	job, ph, err := startInJob(cmd)
	if err != nil {
		r.mu.Unlock()
		return nil, err
	}
	p := &Program{job: job, ph: ph, done: make(chan struct{}), release: r.mu.Unlock}
	go func() { cmd.Wait(); close(p.done) }()
	return p, nil
}

// Exited meldet das Ende des Hauptprozesses und seinen Code.
func (p *Program) Exited() (uint32, bool) {
	if ev, err := windows.WaitForSingleObject(p.ph, 0); err != nil || ev != windows.WAIT_OBJECT_0 {
		return 0, false
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.ph, &code); err != nil {
		return 0, false
	}
	return code, true
}

// jobAccounting ist JOBOBJECT_BASIC_ACCOUNTING_INFORMATION.
type jobAccounting struct {
	TotalUserTime, TotalKernelTime, PeriodUserTime, PeriodKernelTime    int64
	PageFaults, TotalProcesses, ActiveProcesses, TotalTerminatedProcess uint32
}

// Empty meldet, ob kein Prozess des Baums mehr läuft.
func (p *Program) Empty() bool {
	var info jobAccounting
	err := windows.QueryInformationJobObject(p.job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
	return err == nil && info.ActiveProcesses == 0
}

// Close beendet, was noch läuft, und gibt den Runner frei, auch mehrfach.
func (p *Program) Close() {
	p.once.Do(func() {
		windows.TerminateJobObject(p.job, 1)
		<-p.done
		windows.CloseHandle(p.ph)
		windows.CloseHandle(p.job)
		p.release()
	})
}
