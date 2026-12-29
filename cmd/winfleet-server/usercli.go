package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// userCmd verwaltet Konten des Webinterface. Sperren geht bewusst nur über
// die Kommandozeile, also mit Zugriff auf den Server: Ein übernommenes Konto
// soll die anderen nicht aussperren können.
//
//	winfleet-server user list
//	winfleet-server user disable <name> [Grund]
//	winfleet-server user enable <name>
func userCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("user list | disable <name> [Grund] | enable <name>")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("user "+sub, flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch sub {
	case "list":
		list, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSTATUS\tLETZTE ANMELDUNG\tSITZUNGEN\tANGELEGT\tVON")
		for _, u := range list {
			status := "aktiv"
			if !u.Disabled.IsZero() {
				status = "gesperrt seit " + u.Disabled.Local().Format("2006-01-02 15:04")
			}
			last := "-"
			if !u.LastLogin.IsZero() {
				last = u.LastLogin.Local().Format("2006-01-02 15:04")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", u.Name, status, last, u.Sessions, u.CreatedAt.Local().Format("2006-01-02"), u.CreatedBy)
		}
		return w.Flush()
	case "disable", "enable":
		if fs.NArg() < 1 {
			return errors.New("Kontoname fehlt")
		}
		name, err := store.NormalizeUserName(fs.Arg(0))
		if err != nil {
			return err
		}
		disable := sub == "disable"
		reason := strings.Join(fs.Args()[1:], " ")
		if err := st.SetUserDisabled(ctx, cliActor, name, disable, reason, time.Now()); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("Konto %s unbekannt", name)
			}
			return err
		}
		if disable {
			fmt.Println("gesperrt, alle Sitzungen beendet")
		} else {
			fmt.Println("freigegeben")
		}
		return nil
	}
	return fmt.Errorf("unbekannt: user %s", sub)
}
