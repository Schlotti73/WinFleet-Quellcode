package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Schlotti73/WinFleet/internal/agent/logfile"
	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// serviceName ist der Name des Windows-Dienstes.
const serviceName = "winfleet-server"

// stopTimeout: so lange darf das Herunterfahren dauern. Laufende Packs der
// Sicherung bekommen davon 20 Sekunden (I18, backuprun.ShutdownGrace), die
// Ports danach 5. Der Hilfsprozess eines älteren Servers beim Selbsttausch
// wartet 15 + 15 Sekunden und kommt damit aus.
const stopTimeout = 30 * time.Second

// trustedInstaller ist NT SERVICE\TrustedInstaller, das Konto der
// Windows-Wartung. Jeder neue Unterordner von C:\Program Files erbt für es
// Vollzugriff.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// checkProgram prüft Programmdatei und Ordner: Der Dienst läuft als SYSTEM,
// wer die Datei ersetzen kann, wird SYSTEM. Schreiben dürfen nur SYSTEM,
// Administratoren und TrustedInstaller.
func checkProgram(exe string) error {
	p, err := programPolicy()
	if err != nil {
		return err
	}
	if err := p.Check(filepath.Dir(exe), false); err != nil {
		return fmt.Errorf("Programmordner nicht geschützt, Datei zuerst nach C:\\Program Files\\WinFleet kopieren: %w", err)
	}
	if err := p.Check(exe, false); err != nil {
		return fmt.Errorf("Programmdatei nicht geschützt, zuerst nach C:\\Program Files\\WinFleet kopieren: %w", err)
	}
	return nil
}

func programPolicy() (secure.Policy, error) {
	ti, err := windows.StringToSid(trustedInstaller)
	if err != nil {
		return secure.Policy{}, err
	}
	p := secure.Strict()
	p.Writers = append(p.Writers, ti)
	return p, nil
}

// serviceLog ist das rotierende Log des Dienstes im Datenordner.
func serviceLog(data string) string { return filepath.Join(data, "log", "server.log") }

// installCmd: winfleet-server install -data <ordner> -names <name,...> [-agent-addr] [-web-addr]
func installCmd(args []string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("install braucht eine Konsole als Administrator")
	}
	o := serveFlags("install", args)
	abs, err := filepath.Abs(o.data)
	if err != nil {
		return err
	}
	o.data = abs
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := checkProgram(exe); err != nil {
		return err
	}
	if err := datadir.Protect(o.data); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("Dienst %s gibt es schon (erst winfleet-server uninstall)", serviceName)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "WinFleet Server",
		Description:      "Zentraler WinFleet-Server: Agent-Port und Webinterface.",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "LocalSystem",
		ErrorControl:     mgr.ErrorNormal,
	}, "service", "-data", o.data, "-agent-addr", o.addr, "-web-addr", o.webAddr, "-names", o.names)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Minute},
	}, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("Wiederherstellung einstellen: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("Dienst eingerichtet, Start gescheitert (Log: %s): %w", serviceLog(o.data), err)
	}
	fmt.Printf("Dienst %s eingerichtet und gestartet.\n  Datenordner %s\n  Log         %s\n", serviceName, o.data, serviceLog(o.data))
	fmt.Println("Ohne Konto steht der einmalige Einrichtungslink im Log.")
	return nil
}

// uninstallCmd stoppt und entfernt den Dienst. Der Datenordner bleibt.
func uninstallCmd(args []string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("uninstall braucht eine Konsole als Administrator")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("Dienst %s nicht gefunden: %w", serviceName, err)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
		deadline := time.Now().Add(stopTimeout + 5*time.Second)
		for time.Now().Before(deadline) {
			if st, err := s.Query(); err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Println("Dienst entfernt. Der Datenordner bleibt erhalten.")
	return nil
}

// serviceCmd ist der Einstieg, den der Dienststeuerungs-Manager aufruft.
func serviceCmd(args []string) error {
	o := serveFlags("service", args)
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return errors.New("service startet nur als Windows-Dienst; im Vordergrund: winfleet-server serve")
	}
	// Das Log liegt im Datenordner; runServer schützt ihn gleich danach samt
	// Log-Datei.
	w, err := logfile.Open(serviceLog(o.data), logfile.DefaultLimit)
	if err != nil {
		return err
	}
	defer w.Close()
	log := slog.New(slog.NewTextHandler(w, nil))
	err = svc.Run(serviceName, &handler{run: func(ctx context.Context) error { return runServer(ctx, o, log) }, log: log})
	if err != nil {
		log.Error("Dienst", "err", err)
	}
	return err
}

type handler struct {
	run func(ctx context.Context) error
	log *slog.Logger
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				h.log.Error("Server beendet mit Fehler", "err", err)
				// Exit-Code ungleich 0: Windows startet den Dienst neu.
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				h.log.Info("Dienst wird beendet")
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopTimeout / time.Millisecond)}
				cancel()
				select {
				case <-done:
				case <-time.After(stopTimeout):
					h.log.Warn("Server hat sich nicht rechtzeitig beendet")
				}
				return false, 0
			}
		}
	}
}

// serviceRunning meldet, ob der Dienst läuft oder gerade startet. Gibt es
// ihn nicht, ist das false ohne Fehler. Es fragt nur den Zustand ab, das
// geht auch ohne Administratorrechte.
func serviceRunning() (bool, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(m)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return false, err
	}
	s, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &st); err != nil {
		return false, err
	}
	return st.CurrentState != windows.SERVICE_STOPPED, nil
}
