package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// backupSourceCmd ordnet einem neu aufgesetzten PC seinen alten zu (S17),
// wie die Seite „Alter PC“ im Webinterface und mit denselben Regeln: Der alte
// muss gesperrt oder gelöscht sein, und lesen darf der neue nur mit dem
// Vermerk aus restore-allow.
func backupSourceCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("show, set oder clear")
	}
	sub := args[0]
	fs := flag.NewFlagSet("backup-source "+sub, flag.ExitOnError)
	data := dataFlag(fs)
	agent := fs.String("agent", "", "Agent-ID des neuen PCs")
	from := fs.String("from", "", "Agent-ID des alten PCs (set)")
	fs.Parse(args[1:])
	if *agent == "" || fs.NArg() != 0 {
		return errors.New("-agent fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch sub {
	case "show":
		r, err := st.RestoreSource(ctx, *agent)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Println("keine Zuordnung")
			return nil
		}
		if err != nil {
			return err
		}
		a, err := st.GetAgent(ctx, *agent)
		if err != nil {
			return err
		}
		allowed := "fehlt"
		if a.RestoreUntil.After(time.Now()) {
			allowed = "gilt bis " + a.RestoreUntil.Local().Format("2006-01-02 15:04")
		}
		fmt.Printf("%s  %s  zugeordnet %s von %s, Vermerk am PC %s\n", r.SourceID, r.SourceName,
			r.CreatedAt.Local().Format("2006-01-02 15:04"), r.CreatedBy, allowed)
		return nil
	case "set":
		id, err := backup.ParseID(*from)
		if err != nil {
			return errors.New("-from: ID des alten PCs nötig")
		}
		name := "PC " + id.String()[:8]
		if a, err := st.GetAgent(ctx, id.String()); err == nil {
			name = a.Hostname
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := st.SetRestoreSource(ctx, cliActor, *agent, id.String(), name, time.Now()); err != nil {
			return err
		}
		fmt.Printf("zugeordnet: %s. Am neuen PC jetzt winfleet-agent restore-allow ausführen.\n", name)
		return nil
	case "clear":
		if err := st.ClearRestoreSource(ctx, cliActor, *agent, time.Now()); err != nil {
			return err
		}
		fmt.Println("Zuordnung aufgehoben")
		return nil
	}
	return fmt.Errorf("unbekannt: %s", sub)
}
