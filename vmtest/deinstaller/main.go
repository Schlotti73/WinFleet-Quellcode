//go:build windows

// Command deinstaller spielt auf der Test-VM den Deinstaller eines Programms
// (Phase software in Test-B2Lauf.ps1, E40). Er fasst nur an, was die Probe
// angelegt hat: Schlüssel, die mit WFProbe beginnen, und Ordner unter
// Program Files\WinFleet-Probe.
//
//	-mode still    startet sich als Kopie aus TEMP und endet sofort, wie viele
//	               echte Deinstaller; die Kopie löscht Ordner und Eintrag
//	-mode haengt   wartet mit einem Kindprozess, als wäre ein Fenster offen
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

const uninstall = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`

func main() {
	mode := flag.String("mode", "", "still, kopie, haengt oder schlaeft")
	key := flag.String("key", "", "Schlüssel unter Uninstall")
	dir := flag.String("dir", "", "Ordner des Programms (nur kopie)")
	flag.Parse()
	if err := run(*mode, *key, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "FEHLER:", err)
		os.Exit(1)
	}
}

func run(mode, key, dir string) error {
	if !strings.HasPrefix(key, "WFProbe") || strings.ContainsAny(key, `\/`) {
		return errors.New("nur Schlüssel der Probe")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	switch mode {
	case "still":
		tmp := filepath.Join(os.TempDir(), "wfprobe-"+key+".exe")
		if err := copyFile(self, tmp); err != nil {
			return err
		}
		return exec.Command(tmp, "-mode", "kopie", "-key", key, "-dir", filepath.Dir(self)).Start()
	case "kopie":
		root := filepath.Join(os.Getenv("ProgramFiles"), "WinFleet-Probe") + `\`
		if clean := filepath.Clean(dir); !strings.HasPrefix(strings.ToLower(clean), strings.ToLower(root)) {
			return errors.New("nur Ordner der Probe")
		}
		time.Sleep(5 * time.Second)
		if err := os.RemoveAll(filepath.Clean(dir)); err != nil {
			return err
		}
		return registry.DeleteKey(registry.LOCAL_MACHINE, uninstall+key)
	case "haengt":
		if err := exec.Command(self, "-mode", "schlaeft", "-key", key).Start(); err != nil {
			return err
		}
		time.Sleep(2 * time.Hour)
		return nil
	case "schlaeft":
		time.Sleep(2 * time.Hour)
		return nil
	}
	return fmt.Errorf("unbekannt: %q", mode)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
