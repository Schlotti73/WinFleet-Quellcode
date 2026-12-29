// winfleet-agent ist der Agent auf den Windows-PCs. Er läuft als Dienst unter
// SYSTEM; die Befehle unten dienen Einrichtung und Test.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/app"
	"github.com/Schlotti73/WinFleet/internal/agent/autoupdate"
	"github.com/Schlotti73/WinFleet/internal/agent/layout"
	"github.com/Schlotti73/WinFleet/internal/agent/logfile"
	"github.com/Schlotti73/WinFleet/internal/agent/runtimepin"
	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"github.com/Schlotti73/WinFleet/internal/agent/service"
	"github.com/Schlotti73/WinFleet/internal/agent/tray"
	"github.com/Schlotti73/WinFleet/internal/agent/trust"
)

// Version wird beim Release per -ldflags gesetzt.
var Version = "0.8.0"

// brokenForTest setzt tools/release -broken-for-test (nur Test-Builds): Der
// Dienst endet sofort und erreicht nie den Server. So prüft die VM-Probe den
// Rücksprung.
var brokenForTest string

// backupGraceForTest setzt tools/release -backup-grace-for-test (nur
// Test-Builds): So lange wartet ein Agent-Update auf eine laufende
// Sicherung statt 30 Minuten (I7).
var backupGraceForTest string

// removeLimitForTest setzt tools/release -remove-limit-for-test (nur
// Test-Builds): Zeitlimit von software.remove statt 30 Minuten (E40).
var removeLimitForTest string

func main() {
	if service.IsService() {
		os.Exit(runService())
	}
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll":
		err = enroll(args)
	case "run":
		err = runConsole(args)
	case "install":
		err = install()
	case "uninstall":
		err = needAdmin(service.Uninstall)
	case "version":
		pin, _ := runtimepin.Pin()
		fmt.Printf("%s (Laufzeitpaket %s)\n", Version, pin.Version)
	case "selfcheck":
		err = selfCheck()
	case "update-guard":
		os.Exit(runGuard())
	case "msi-check":
		err = msiCheck()
	case "purge":
		err = needAdmin(purge)
	case tray.Command:
		// Startet nur der Dienst, mit den Rechten des angemeldeten Nutzers.
		err = tray.Show(os.Stdin)
	case "restore-allow":
		err = needAdmin(func() error { return restoreAllow(args) })
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Aufruf (als Administrator):
  winfleet-agent enroll -server https://host:8443 -fingerprint <SHA-256 der CA>   (Token über WINFLEET_TOKEN)
  winfleet-agent install      Dienst einrichten
  winfleet-agent uninstall    Dienst entfernen
  winfleet-agent run          im Vordergrund laufen (Test)
  winfleet-agent version
  winfleet-agent selfcheck    Version, Laufzeitpaket und Skripte dieser Datei als JSON
  winfleet-agent msi-check    Voraussetzungen prüfen (Setup)
  winfleet-agent purge        Ablage, Identität und Wächter entfernen (Deinstallation)
  winfleet-agent restore-allow [-user alt=neu …]
                              Restore an den alten Ort für 24 Stunden erlauben
                              (Neuaufsetzen von Hand). -user ordnet einen alten
                              Profilordner einem neuen zu, wenn er anders heißt
  winfleet-agent restore-allow -off
                              den Vermerk aufheben

Entwicklung ohne Administratorrechte: -dev <Ordner> bei enroll und run.`)
	os.Exit(2)
}

func needAdmin(f func() error) error {
	if !service.IsElevated() {
		return errors.New("erhöhte Rechte nötig (als Administrator ausführen)")
	}
	return f()
}

// newApp baut den Agent. Mit dev läuft er ohne erhöhte Rechte in einem
// eigenen Ordner, die Rechte gelten dann zusätzlich für den aktuellen Nutzer.
func newApp(dev string, log *slog.Logger) (*app.App, error) {
	pin, err := runtimepin.Pin()
	if err != nil {
		return nil, err
	}
	a := &app.App{Layout: layout.Default(), Policy: secure.Strict(), Keys: secure.DPAPI{}, Version: Version,
		RuntimeZip: app.DefaultRuntimeZip(pin.Version), Log: log}
	if dev != "" {
		p, err := secure.ForCurrentUser()
		if err != nil {
			return nil, err
		}
		a.Layout, a.Policy = layout.Layout{Root: dev}, p
		return a, nil
	}
	if !service.IsElevated() {
		return nil, errors.New("erhöhte Rechte nötig (als Administrator ausführen) oder -dev <Ordner>")
	}
	a.AutoUpdate = autoupdate.Machine()
	return a, nil
}

func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "", "Server-Adresse, https://host:8443")
	fp := fs.String("fingerprint", "", "SHA-256-Fingerabdruck der CA")
	dev := fs.String("dev", "", "Entwicklungsordner statt %ProgramData%\\wus")
	fs.Parse(args)
	// Das Token kommt nie über die Befehlszeile, damit es nicht in
	// Prozesslisten oder Protokollen landet.
	token := os.Getenv("WINFLEET_TOKEN")
	if *server == "" || *fp == "" || token == "" {
		return errors.New("-server, -fingerprint und WINFLEET_TOKEN sind nötig")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a, err := newApp(*dev, log)
	if err != nil {
		return err
	}
	id, err := a.Enroll(context.Background(), *server, *fp, token)
	if err != nil {
		return err
	}
	fmt.Printf("beigetreten als %s, Zertifikat gültig bis %s\n", id.AgentID, id.Cert.NotAfter.Local().Format("2006-01-02"))
	return nil
}

func openLog(l layout.Layout, alsoStderr bool) (*slog.Logger, io.Closer, error) {
	w, err := logfile.Open(l.Log(), logfile.DefaultLimit)
	if err != nil {
		return nil, nil, err
	}
	var out io.Writer = w
	if alsoStderr {
		out = io.MultiWriter(w, os.Stderr)
	}
	return slog.New(slog.NewTextHandler(out, nil)), w, nil
}

func runConsole(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dev := fs.String("dev", "", "Entwicklungsordner statt %ProgramData%\\wus")
	zip := fs.String("runtime", "", "Pfad zum Laufzeitpaket (Standard: neben der Agent-Datei)")
	fs.Parse(args)
	a, err := newApp(*dev, slog.Default())
	if err != nil {
		return err
	}
	if *zip != "" {
		a.RuntimeZip = *zip
	}
	if err := a.PrepareStore(); err != nil {
		return err
	}
	log, closer, err := openLog(a.Layout, true)
	if err != nil {
		return err
	}
	defer closer.Close()
	a.Log = log
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return a.Run(ctx)
}

func runService() int {
	a, err := newApp("", slog.Default())
	if err == nil {
		err = a.PrepareStore()
	}
	if a != nil {
		a.EnrollFrom = registryEnroll{}
	}
	if err != nil {
		// Ohne Ablage kein Log; der Dienststeuerungs-Manager sieht den Exit-Code.
		return 1
	}
	log, closer, err := openLog(a.Layout, false)
	if err != nil {
		return 1
	}
	defer closer.Close()
	a.Log, a.Symbol = log, true
	if brokenForTest == "1" {
		log.Error("TEST-BUILD: absichtlich defekt, der Dienst endet sofort", "version", Version)
		return 1
	}
	if backupGraceForTest != "" && trust.TestBuild() {
		if d, err := time.ParseDuration(backupGraceForTest); err == nil {
			a.BackupUpdateGrace = d
			log.Warn("TEST-BUILD: Agent-Update wartet auf die Sicherung nur so lange", "dauer", d)
		}
	}
	if removeLimitForTest != "" && trust.TestBuild() {
		if d, err := time.ParseDuration(removeLimitForTest); err == nil {
			a.RemoveLimit = d
			log.Warn("TEST-BUILD: kürzeres Zeitlimit für das Entfernen von Programmen", "dauer", d)
		}
	}
	if err := service.EnsureRecovery(); err != nil {
		log.Warn("Wiederanlauf des Dienstes nicht eingestellt", "err", err)
	}
	if err := service.Run(a.Run, log); err != nil {
		log.Error("Dienst", "err", err)
		return 1
	}
	return 0
}

func install() error {
	return needAdmin(func() error {
		exe, err := service.Executable()
		if err != nil {
			return err
		}
		if err := service.Install(exe); err != nil {
			return err
		}
		fmt.Println("Dienst eingerichtet. Starten mit: sc.exe start " + service.Name)
		return nil
	})
}
