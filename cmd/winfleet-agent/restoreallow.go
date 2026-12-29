package main

import (
	"errors"
	"flag"
	"fmt"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/layout"
	"github.com/Schlotti73/WinFleet/internal/agent/restoreallow"
	"github.com/Schlotti73/WinFleet/internal/agent/secure"
)

// restoreAllow setzt den lokalen Vermerk für backup.restore im Modus
// original (S8, S17) oder hebt ihn auf. Nur hier am PC, mit erhöhten
// Rechten; der Server kann ihn nicht setzen. Der Dienst meldet ihn beim
// nächsten Heartbeat an den Server.
//
// Auch welches alte Profil zu welchem neuen gehört, steht nur hier: Sonst
// könnte ein übernommener Server die Dateien des einen Nutzers einem anderen
// geben.
func restoreAllow(args []string) error {
	fs := flag.NewFlagSet("restore-allow", flag.ExitOnError)
	off := fs.Bool("off", false, "Vermerk aufheben")
	var pairs []string
	fs.Func("user", "alter=neuer Profilordner unter C:\\Users, wiederholbar", func(s string) error {
		pairs = append(pairs, s)
		return nil
	})
	fs.Parse(args)
	if fs.NArg() != 0 || (*off && len(pairs) > 0) {
		return errors.New("restore-allow [-user alt=neu …] oder restore-allow -off")
	}
	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("Konto nicht ermittelbar: %w", err)
	}
	state, now := layout.Default().State(), time.Now()
	file := filepath.Join(state, restoreallow.FileName)
	if *off {
		ok, err := restoreallow.Off(state, u.Username, now)
		if err == nil && ok {
			err = secure.Strict().AdoptFile(file)
		}
		switch {
		case err != nil:
			return err
		case !ok:
			fmt.Println("Es gab keinen gültigen Vermerk.")
		default:
			fmt.Println("Vermerk aufgehoben. Restore im Modus original ist wieder gesperrt.")
		}
		return nil
	}
	profiles, err := backupjob.ProfileFolders()
	if err != nil {
		return fmt.Errorf("Profile nicht lesbar: %w", err)
	}
	users, err := restoreallow.ParseUsers(pairs, profiles)
	if err != nil {
		return err
	}
	until, err := restoreallow.Set(state, u.Username, users, now)
	if err != nil {
		return err
	}
	if err := secure.Strict().AdoptFile(file); err != nil {
		return err
	}
	fmt.Printf("Restore im Modus original ist bis %s erlaubt (aufheben: winfleet-agent restore-allow -off).\n", until.Local().Format("02.01.2006 15:04"))
	fmt.Println("Der Dienst meldet den Vermerk beim nächsten Kontakt an den Server; dort steht er im Audit-Log.")
	for old, to := range users {
		fmt.Printf("Dateien aus dem alten Profil %s kommen nach %s.\n", old, to)
	}
	fmt.Printf("Profile auf diesem PC: %s. Andere alte Profile gehen in das mit demselben Ordnernamen.\n", strings.Join(profiles, ", "))
	fmt.Println("Fehlt ein Nutzer, muss er sich erst einmal anmelden.")
	return nil
}
