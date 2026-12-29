package selfupdate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// TaskName ist die geplante Aufgabe des Wächters.
// Der alte Name aus der Zeit als winupd bleibt bewusst (.docs/Umbenennung-WinFleet.md,
// Abschnitt 2).
// Während eines Updates räumt die neue Agent-Datei die Aufgabe der alten über diesen Namen ab.
const TaskName = `winupd-update-guard`

// mutexName hält der laufende Wächter; so gibt es nie zwei.
// Der alte Name aus der Zeit als winupd bleibt bewusst (.docs/Umbenennung-WinFleet.md,
// Abschnitt 2).
// Alte und neue Agent-Datei müssen denselben Mutex sehen.
const mutexName = `Global\winupd-update-guard`

// Windows ist die Plattform unter Windows.
type Windows struct {
	// TempDir nimmt die Aufgabenbeschreibung auf (geschützter Ordner).
	TempDir string
}

func schtasks() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe")
}

// SelfCheck startet die neue Datei mit „selfcheck“.
func (Windows) SelfCheck(ctx context.Context, exe string) (release.SelfCheck, error) {
	var sc release.SelfCheck
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "selfcheck")
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	out, err := cmd.Output()
	if err != nil {
		return sc, err
	}
	if err := protocol.DecodeStrict(bytes.NewReader(out), &sc); err != nil {
		return sc, fmt.Errorf("Ausgabe unlesbar: %w", err)
	}
	return sc, nil
}

// StartGuard richtet die Aufgabe ein und startet sie. Die Aufgabe läuft als
// SYSTEM beim Systemstart und auf Anforderung; der Wächter ist damit kein
// Kind des Dienstes und überlebt dessen Ende.
func (w Windows) StartGuard(exe string) error {
	xmlPath := filepath.Join(w.TempDir, "guard-task.xml")
	if err := os.MkdirAll(w.TempDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(xmlPath, utf16File(taskXML(exe)), 0o600); err != nil {
		return err
	}
	defer os.Remove(xmlPath)
	if out, err := exec.Command(schtasks(), "/Create", "/TN", TaskName, "/XML", xmlPath, "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("Aufgabe anlegen: %v: %s", err, bytes.TrimSpace(out))
	}
	if err := flushTaskCache(); err != nil {
		return fmt.Errorf("Aufgabe auf die Platte schreiben: %w", err)
	}
	if out, err := exec.Command(schtasks(), "/Run", "/TN", TaskName).CombinedOutput(); err != nil {
		return fmt.Errorf("Aufgabe starten: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// taskCacheKey hält die Registrierung aller geplanten Aufgaben. Die XML-Datei
// unter System32\Tasks allein genügt der Aufgabenplanung beim Systemstart nicht.
const taskCacheKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`

var procRegFlushKey = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegFlushKey")

// flushTaskCache schreibt die Registry-Hive mit der Registrierung der Aufgabe
// sofort auf die Platte. Windows schreibt Registry-Änderungen sonst verzögert
// zurück: In der VM-Probe M8 (2026-12-17) fehlte die 40 Sekunden vor einem
// Stromausfall angelegte Aufgabe beim Systemstart, obwohl ihre XML-Datei da
// war. Der Wächter lief nie, und die defekte neue Version blieb stehen.
// RegFlushKey kehrt erst zurück, wenn die ganze Hive geschrieben ist.
// Den Schlüssel dürfen nur SYSTEM und Administratoren öffnen.
func flushTaskCache() error { return flushKey(registry.LOCAL_MACHINE, taskCacheKey) }

func flushKey(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		return err
	}
	defer k.Close()
	if r, _, _ := procRegFlushKey.Call(uintptr(k)); r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// RemoveGuard entfernt die Aufgabe. Ein laufender Wächter endet dadurch
// nicht.
func (Windows) RemoveGuard() error {
	if exec.Command(schtasks(), "/Query", "/TN", TaskName).Run() != nil {
		return nil
	}
	if out, err := exec.Command(schtasks(), "/Delete", "/TN", TaskName, "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// GuardRunning prüft, ob ein Wächter seinen Mutex hält.
func (Windows) GuardRunning() bool {
	name, _ := windows.UTF16PtrFromString(mutexName)
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

// AcquireGuard nimmt den Mutex des Wächters. false: Ein anderer läuft schon.
func AcquireGuard() (release func(), ok bool, err error) {
	name, _ := windows.UTF16PtrFromString(mutexName)
	h, err := windows.CreateMutex(nil, true, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h) }, true, nil
}

func taskXML(exe string) string {
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>WinFleet: Wächter für das Agent-Update. Wird nach dem Update automatisch entfernt.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>` + html.EscapeString(exe) + `</Command>
      <Arguments>update-guard</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// utf16File kodiert s als UTF-16LE mit BOM, wie schtasks es erwartet.
func utf16File(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xFF, 0xFE
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], v)
	}
	return b
}

// ReplaceFile legt src an die Stelle von dst: erst eine durchgeschriebene
// Kopie neben dst, dann MoveFileEx mit Ersetzen und Durchschreiben. Auf
// demselben Laufwerk ist das ein einziger Schritt im Dateisystem.
func ReplaceFile(src, dst string) error {
	tmp := dst + ".neu"
	os.Remove(tmp)
	if _, err := copyVerified(src, tmp); err != nil {
		return err
	}
	from, _ := windows.UTF16PtrFromString(tmp)
	to, _ := windows.UTF16PtrFromString(dst)
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// SCM steuert den Dienst über den Dienststeuerungs-Manager.
type SCM struct {
	Name    string
	Timeout time.Duration // Warten auf das Ende (Standard 60 s)
}

func (s SCM) open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	sv, err := m.OpenService(s.Name)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, sv, nil
}

// Stop beendet den Dienst. Hängt er länger als Timeout, wird der Prozess
// beendet; der Auftrag darin gilt beim nächsten Start als unterbrochen.
func (s SCM) Stop(ctx context.Context) error {
	m, sv, err := s.open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer sv.Close()
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	st, err := sv.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := sv.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
		!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
		return err
	}
	if waitState(ctx, sv, svc.Stopped, timeout) {
		return nil
	}
	st, err = sv.Query()
	if err != nil {
		return err
	}
	if st.ProcessId != 0 {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, st.ProcessId)
		if err == nil {
			windows.TerminateProcess(h, 1)
			windows.WaitForSingleObject(h, 30000)
			windows.CloseHandle(h)
		}
	}
	if waitState(ctx, sv, svc.Stopped, 30*time.Second) {
		return nil
	}
	return errors.New("Dienst endet nicht")
}

// Start startet den Dienst.
func (s SCM) Start() error {
	m, sv, err := s.open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer sv.Close()
	if err := sv.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func waitState(ctx context.Context, sv *mgr.Service, want svc.State, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := sv.Query(); err == nil && st.State == want {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
	return false
}
