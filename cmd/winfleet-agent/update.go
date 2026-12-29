package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/autoupdate"
	"github.com/Schlotti73/WinFleet/internal/agent/enrollreg"
	"github.com/Schlotti73/WinFleet/internal/agent/layout"
	"github.com/Schlotti73/WinFleet/internal/agent/logfile"
	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/reboot"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/runtimepin"
	"github.com/Schlotti73/WinFleet/internal/agent/selfupdate"
	"github.com/Schlotti73/WinFleet/internal/agent/service"
	"github.com/Schlotti73/WinFleet/internal/agent/sysinfo"
	"github.com/Schlotti73/WinFleet/internal/agent/tray"
	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// selfCheck gibt aus, was in dieser Datei steckt. tools/release und der alte
// Agent vor dem Wechsel vergleichen das mit dem Manifest.
func selfCheck() error {
	pin, err := runtimepin.Pin()
	if err != nil {
		return err
	}
	scripts, err := runner.ScriptsSHA256(ps.FS)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(release.SelfCheck{Version: Version,
		Runtime:       release.RuntimeRef{Version: pin.Version, ZipSHA256: pin.ZipSHA256, ManifestSHA256: pin.ManifestSHA256},
		ScriptsSHA256: scripts, TestBuild: trust.TestBuild()})
}

// runGuard ist der Wächter beim Agent-Update. Er läuft aus der gesicherten
// alten Datei als geplante Aufgabe unter SYSTEM und schreibt ein eigenes Log,
// damit er nicht mit dem Dienst um agent.log konkurriert.
func runGuard() int {
	if !service.IsElevated() {
		fmt.Fprintln(os.Stderr, "Fehler: Der Wächter läuft nur als SYSTEM oder Administrator")
		return 2
	}
	l := layout.Default()
	w, err := logfile.Open(filepath.Join(l.Root, "log", "guard.log"), logfile.DefaultLimit)
	if err != nil {
		return 1
	}
	defer w.Close()
	log := slog.New(slog.NewTextHandler(w, nil)).With("wächter", Version)
	unlock, ok, err := selfupdate.AcquireGuard()
	if err != nil {
		log.Error("Mutex des Wächters", "err", err)
		return 1
	}
	if !ok {
		log.Info("Ein anderer Wächter läuft schon")
		return 0
	}
	defer unlock()
	plat := selfupdate.Windows{TempDir: l.Temp()}
	g := &selfupdate.Guard{
		Files:      selfupdate.NewFiles(l.State(), l.Update(), l.RuntimeZips()),
		Svc:        selfupdate.SCM{Name: service.Name},
		Replace:    selfupdate.ReplaceFile,
		BootTime:   reboot.BootTime,
		RemoveTask: plat.RemoveGuard,
		Log:        log,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Minute)
	defer cancel()
	if err := g.Run(ctx); err != nil {
		log.Error("Wächter", "err", err)
		return 1
	}
	return 0
}

// msiCheck prüft die Voraussetzungen, die das MSI nicht selbst prüfen kann:
// winget (App Installer) für alle Nutzer. Windows 11 und x64 prüft schon die
// Startbedingung des MSI; hier zur Sicherheit noch einmal. Das Setup
// installiert nichts nach (E1).
func msiCheck() error {
	osInfo, err := sysinfo.OS()
	if err != nil {
		return err
	}
	if osInfo.Arch != "amd64" || osInfo.Build < 22000 {
		return fmt.Errorf("WinFleet braucht Windows 11 x64, gefunden: Build %d, %s", osInfo.Build, osInfo.Arch)
	}
	pattern := filepath.Join(os.Getenv("ProgramFiles"), "WindowsApps", "Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe", "winget.exe")
	found, _ := filepath.Glob(pattern)
	if len(found) == 0 {
		return errors.New("winget (App Installer) ist auf diesem PC nicht installiert; das Setup installiert ihn nicht nach. Erst App Installer aus dem Microsoft Store oder per winget-Bundle installieren")
	}
	fmt.Println("Voraussetzungen erfüllt:", found[len(found)-1])
	return nil
}

// purge entfernt beim Deinstallieren Ablage, Identität, Laufzeitpakete und
// einen übrig gebliebenen Wächter und stellt die automatische Installation
// von Windows wie vor WinFleet ein (E19). Eine übrige Ausnahme bei Defender
// (E37) nimmt er zurück, die Kopie für das Symbol im Infobereich (E41) löscht
// er. Der Dienst ist dann schon beendet.
func purge() error {
	l := layout.Default()
	if err := (selfupdate.Windows{}).RemoveGuard(); err != nil {
		fmt.Fprintln(os.Stderr, "Aufgabe des Wächters:", err)
	}
	if exe, err := service.Executable(); err != nil {
		fmt.Fprintln(os.Stderr, "Symbol im Infobereich:", err)
	} else if err := tray.Remove(tray.Dir(exe)); err != nil {
		fmt.Fprintln(os.Stderr, "Symbol im Infobereich:", err)
	}
	if err := (enrollreg.Source{}).Clear(); err != nil {
		fmt.Fprintln(os.Stderr, "Beitrittsdaten:", err)
	}
	if restored, err := autoupdate.Machine().Restore(); err != nil {
		fmt.Fprintln(os.Stderr, "Automatische Installation von Windows:", err)
	} else if restored {
		fmt.Println("Automatische Installation von Windows wie vor WinFleet eingestellt")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if a, err := newApp("", slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		fmt.Fprintln(os.Stderr, "Defender-Ausnahme:", err)
	} else if err := a.ClearDefenderExclusion(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Defender-Ausnahme:", err)
	}
	var err error
	for range 5 {
		if err = os.RemoveAll(l.Root); err == nil {
			fmt.Println("entfernt:", l.Root)
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return err
}

// registryEnroll verbindet die Beitrittsdaten des MSI mit dem Agent.
type registryEnroll struct{}

func (registryEnroll) Load() (string, string, string, bool, error) {
	d, ok, err := enrollreg.Source{}.Load()
	return d.Server, d.Fingerprint, d.Token, ok, err
}

func (registryEnroll) Clear() error { return enrollreg.Source{}.Clear() }
