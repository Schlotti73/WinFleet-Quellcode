package runner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// runInJob startet cmd angehalten, weist den Prozess einem Job Object zu und
// setzt ihn erst dann fort. So kann kein Kindprozess vor der Zuweisung
// entstehen. Endet der Hauptprozess oder läuft ctx ab, wird der ganze Job
// beendet, damit keine Installer weiterlaufen.
func runInJob(ctx context.Context, cmd *exec.Cmd) (int, error) {
	job, ph, err := startInJob(cmd)
	if err != nil {
		return -1, err
	}
	defer windows.CloseHandle(job) // KILL_ON_JOB_CLOSE beendet Reste
	defer windows.CloseHandle(ph)

	// Sobald der Hauptprozess endet, den Rest des Baums beenden. Sonst hielte
	// ein verwaister Kindprozess stdout offen und Wait hinge.
	exited := make(chan struct{})
	go func() {
		windows.WaitForSingleObject(ph, windows.INFINITE)
		windows.TerminateJobObject(job, 1)
		close(exited)
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var timedOut bool
	select {
	case err = <-done:
	case <-ctx.Done():
		timedOut = true
		windows.TerminateJobObject(job, 1)
		err = <-done
	}
	<-exited
	if timedOut {
		return -1, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// startInJob startet cmd in einem eigenen Job Object. Beide Handles schließt
// der Aufrufer, danach wartet er mit cmd.Wait.
func startInJob(cmd *exec.Cmd) (job, ph windows.Handle, err error) {
	job, err = newKillJob()
	if err != nil {
		return 0, 0, err
	}
	fail := func(err error) (windows.Handle, windows.Handle, error) {
		windows.CloseHandle(job)
		return 0, 0, err
	}
	cmdLine := ""
	if cmd.SysProcAttr != nil {
		cmdLine = cmd.SysProcAttr.CmdLine
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW,
		HideWindow:    true,
		CmdLine:       cmdLine,
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	// Go hält das Prozess-Handle offen, die PID kann bis Wait also nicht neu
	// vergeben werden.
	ph, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|
		windows.PROCESS_SUSPEND_RESUME|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false, uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return fail(fmt.Errorf("Prozess öffnen: %w", err))
	}
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(ph)
		return fail(fmt.Errorf("Job Object zuweisen: %w", err))
	}
	if r, _, _ := procNtResumeProcess.Call(uintptr(ph)); r != 0 {
		windows.TerminateJobObject(job, 1)
		cmd.Wait()
		windows.CloseHandle(ph)
		return fail(fmt.Errorf("Prozess fortsetzen: NTSTATUS 0x%x", r))
	}
	return job, ph, nil
}

func newKillJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}
