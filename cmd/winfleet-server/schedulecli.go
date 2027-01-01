package main

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
)

// scheduleCmd: winfleet-server backup-schedule [-dir <ordner>] [-keep 14]
// [-at 03:00] [-off]. Ohne Schalter zeigt es Zeitplan und Stand der
// Wartung. Ziel und Passphrase der täglichen .wfbak gehen nur über die
// Kommandozeile (I6, I8).
func scheduleCmd(args []string) error {
	fs := flag.NewFlagSet("backup-schedule", flag.ExitOnError)
	data := dataFlag(fs)
	dir := fs.String("dir", "", "Ordner der täglichen .wfbak, nicht auf dem Datenträger des Datenordners und nicht auf dem Volume des Repositorys")
	keep := fs.Int("keep", 0, fmt.Sprintf("so viele tägliche .wfbak bleiben (Vorgabe %d)", backuprepo.DefaultKeep))
	at := fs.String("at", "", fmt.Sprintf("Uhrzeit der Wartung, HH:MM in Ortszeit (Vorgabe %s, nach dem Sicherungsfenster)", backuprepo.DefaultAt))
	off := fs.Bool("off", false, "tägliche .wfbak abschalten")
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	s, err := backuprepo.LoadSchedule(*data)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	delete(set, "data")
	if len(set) == 0 {
		return showSchedule(*data, s)
	}
	if *off && set["dir"] {
		return errors.New("-off und -dir schließen sich aus")
	}
	var changes []string
	if set["dir"] {
		abs, err := filepath.Abs(*dir)
		if err != nil {
			return err
		}
		if err := backuprepo.CheckWfbakTarget(*data, abs); err != nil {
			return err
		}
		s.WfbakDir = abs
		changes = append(changes, "Ziel "+abs)
	}
	if *off {
		s.WfbakDir = ""
		changes = append(changes, "tägliche .wfbak aus")
	}
	if set["keep"] {
		s.Keep = *keep
		changes = append(changes, fmt.Sprintf("%d behalten", *keep))
	}
	if set["at"] {
		s.At = *at
		changes = append(changes, "Wartung um "+*at)
	}
	if err := backuprepo.SaveSchedule(*data, s); err != nil {
		return err
	}
	if err := record(*data, "backup.schedule", s.WfbakDir, strings.Join(changes, ", ")); err != nil {
		return err
	}
	fmt.Println("Gespeichert: " + strings.Join(changes, ", ") + ". Der Dienst übernimmt es ohne Neustart.")
	if s.WfbakDir != "" && !fileExists(filepath.Join(*data, passFile)) {
		fmt.Println("Es fehlt noch die Passphrase: winfleet-server backup-passphrase")
	}
	return nil
}

func showSchedule(data string, s backuprepo.Schedule) error {
	fmt.Printf("%-14s täglich um %s\n", "Wartung", s.At)
	if s.WfbakDir == "" {
		fmt.Printf("%-14s keins, tägliche .wfbak aus (backup-schedule -dir <ordner>)\n", "Ziel")
	} else {
		pass := "gesetzt"
		if !fileExists(filepath.Join(data, passFile)) {
			pass = "FEHLT (backup-passphrase)"
		}
		fmt.Printf("%-14s %s, %d bleiben, Passphrase %s\n", "Ziel", s.WfbakDir, s.Keep, pass)
	}
	state, err := backuprepo.LoadState(data)
	if err != nil {
		return err
	}
	labels := []struct{ task, name string }{
		{backuprepo.TaskWfbak, ".wfbak"},
		{backuprepo.TaskCleanup, "Aufräumen"},
		{backuprepo.TaskSample, "Stichprobe"},
		{backuprepo.TaskStructure, "Struktur"},
	}
	if backuprepo.DisksSupported {
		labels = append(labels, struct{ task, name string }{backuprepo.TaskDisks, "Festplatten"})
	}
	for _, l := range labels {
		ts, ok := state[l.task]
		if !ok {
			fmt.Printf("%-14s noch nie gelaufen\n", l.name)
			continue
		}
		line := fmt.Sprintf("%-14s zuletzt erfolgreich %s", l.name, when(ts.Success))
		if ts.Error != "" {
			line += fmt.Sprintf(", FEHLER am %s: %s", ts.Attempt.Local().Format("2006-01-02 15:04"), ts.Error)
		}
		if l.task == backuprepo.TaskWfbak && !ts.Success.IsZero() && time.Since(ts.Success) > 48*time.Hour {
			line += " (älter als 2 Tage)"
		}
		fmt.Println(line)
	}
	return nil
}
