// Package service ist die Dienststeuerung des Agents unter Windows.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Name ist der Dienstname.
const Name = "winfleet-agent"

// StopTimeout ist die Zeit, die ein laufender Auftrag beim Beenden bekommt.
// Danach meldet der nächste Start ihn als unterbrochen.
const StopTimeout = 25 * time.Second

// IsService meldet, ob der Prozess vom Dienststeuerungs-Manager gestartet
// wurde.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct {
	run func(ctx context.Context) error
	log *slog.Logger
}

// Run läuft als Dienst, bis der Dienststeuerungs-Manager ihn beendet.
func Run(run func(ctx context.Context) error, log *slog.Logger) error {
	return svc.Run(Name, &handler{run: run, log: log})
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				h.log.Error("Agent beendet mit Fehler", "err", err)
				// Ein Exit-Code ungleich 0 löst die Wiederherstellung aus
				// (Neustart des Dienstes).
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				h.log.Info("Dienst wird beendet")
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(StopTimeout / time.Millisecond)}
				cancel()
				select {
				case <-done:
				case <-time.After(StopTimeout):
					h.log.Warn("Agent hat sich nicht rechtzeitig beendet")
				}
				return false, 0
			}
		}
	}
}

// Install richtet den Dienst ein: Konto LocalSystem, automatischer Start
// (verzögert, damit der Systemstart nicht leidet), Neustart nach Absturz.
func Install(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return fmt.Errorf("Dienst %s gibt es schon", Name)
	}
	s, err := m.CreateService(Name, exe, mgr.Config{
		DisplayName:      "WinFleet Agent",
		Description:      "Hält diesen PC über den winfleet-Server mit Updates versorgt.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: "LocalSystem",
		ErrorControl:     mgr.ErrorNormal,
	}, "service")
	if err != nil {
		return err
	}
	defer s.Close()
	err = s.SetRecoveryActions(recovery, uint32((24 * time.Hour).Seconds()))
	if err != nil {
		return fmt.Errorf("Wiederherstellung einstellen: %w", err)
	}
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

// recovery sind die Wartezeiten bis zum Neustart nach einem Fehler.
var recovery = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: time.Minute},
	{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
	{Type: mgr.ServiceRestart, Delay: 15 * time.Minute},
}

// EnsureRecovery stellt sicher, dass der Dienst wie bei Install eingerichtet
// ist: verzögerter automatischer Start, gestaffelter Wiederanlauf, auch wenn
// der Dienst mit Fehlercode endet statt abzustürzen. Das MSI setzt nur den
// einfachen Wiederanlauf; den Rest holt der Dienst beim Start nach.
func EnsureRecovery() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return err
	}
	defer s.Close()
	var errs []error
	if cfg, err := s.Config(); err == nil && (!cfg.DelayedAutoStart || cfg.StartType != mgr.StartAutomatic) {
		cfg.StartType, cfg.DelayedAutoStart = mgr.StartAutomatic, true
		errs = append(errs, s.UpdateConfig(cfg))
	}
	if acts, err := s.RecoveryActions(); err != nil || len(acts) != len(recovery) || acts[1].Delay != recovery[1].Delay {
		errs = append(errs, s.SetRecoveryActions(recovery, uint32((24*time.Hour).Seconds())))
	}
	if on, err := s.RecoveryActionsOnNonCrashFailures(); err != nil || !on {
		errs = append(errs, s.SetRecoveryActionsOnNonCrashFailures(true))
	}
	return errors.Join(errs...)
}

// Uninstall stoppt und entfernt den Dienst.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("Dienst %s nicht gefunden: %w", Name, err)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
		deadline := time.Now().Add(StopTimeout + 5*time.Second)
		for time.Now().Before(deadline) {
			if st, err := s.Query(); err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	return s.Delete()
}

// IsElevated meldet, ob der Prozess erhöhte Rechte hat.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Executable liefert den Pfad der laufenden Datei.
func Executable() (string, error) { return os.Executable() }
