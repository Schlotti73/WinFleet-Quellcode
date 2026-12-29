package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// backupRepoCmd: winfleet-server backup-repo init|verify-code|print-sheet|encryption|status
//
// Alles, womit ein übernommenes Konto die Sicherung aushebeln oder Daten
// freilegen könnte, geht nur hier, nicht im Webinterface (I6).
func backupRepoCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("backup-repo init | verify-code | print-sheet | encryption on|off | status | cleanup | deleted | undelete <stand> | check [-structure|-all] | move -path <ordner> | copy -to <ziel> | ls <stand> | analyze [<pc> [<pc>]] | guardian-key | delete-pc <pc>")
	}
	switch args[0] {
	case "init":
		return repoInitCmd(args[1:])
	case "verify-code":
		return repoVerifyCmd(args[1:])
	case "print-sheet":
		return repoSheetCmd(args[1:])
	case "encryption":
		return repoEncryptCmd(args[1:])
	case "status":
		return repoStatusCmd(args[1:])
	case "cleanup":
		return repoCleanupCmd(args[1:])
	case "deleted":
		return repoDeletedCmd(args[1:])
	case "undelete":
		return repoUndeleteCmd(args[1:])
	case "check":
		return repoCheckCmd(args[1:])
	case "move":
		return repoMoveCmd(args[1:])
	case "copy":
		return repoCopyCmd(args[1:])
	case "ls":
		return repoLsCmd(args[1:])
	case "analyze":
		return repoAnalyzeCmd(args[1:])
	case "guardian-key":
		return repoGuardianCmd(args[1:])
	case "delete-pc":
		return repoDeletePCCmd(args[1:])
	}
	return fmt.Errorf("backup-repo %s unbekannt", args[0])
}

func requireDataDir(data string) error {
	if !fileExists(filepath.Join(data, "ca", "ca.key")) || !fileExists(filepath.Join(data, "winfleet.db")) {
		return fmt.Errorf("%s ist kein Datenordner eines Servers (ca\\ca.key oder winfleet.db fehlt)", data)
	}
	return datadir.Protect(data)
}

// record schreibt einen Eintrag ins Audit-Log.
func record(data, action, target, detail string) error {
	st, err := openStore(data)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Record(context.Background(), cliActor, action, target, detail, time.Now())
}

// readCode liest den Wiederherstellungscode ohne Echo, ohne Terminal eine
// Zeile von der Standardeingabe.
func readCode(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("kein Code eingegeben")
	}
	return strings.TrimSpace(line), nil
}

// repoInitCmd: backup-repo init -path <ordner> -sheet <datei.html>
func repoInitCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo init", flag.ExitOnError)
	data := dataFlag(fs)
	path := fs.String("path", "", `Ordner des Repositorys, leer oder neu, etwa F:\WinFleet-Backup`)
	sheet := fs.String("sheet", "", "Druckblatt (HTML), nicht im Datenordner und nicht auf dem Volume des Repositorys")
	fs.Parse(args)
	if *path == "" {
		return errors.New("-path fehlt")
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	abs, err := filepath.Abs(*path)
	if err != nil {
		return err
	}
	// Erst den Ort des Druckblatts prüfen: Ein Repository ohne Blatt soll
	// nicht entstehen.
	if err := backuprepo.CheckSheetPath(*data, abs, *sheet); err != nil {
		return err
	}
	now := time.Now()
	c, code, err := backuprepo.Init(*data, abs, now)
	if err != nil {
		return err
	}
	sheetErr := backuprepo.WriteSheet(*data, c, code, *sheet, now)
	if err := record(*data, "backup-repo.init", c.Path, fmt.Sprintf("Repository %s, Druckblatt %s", c.ID, *sheet)); err != nil {
		return err
	}
	fmt.Printf("Repository angelegt: %s\n  ID %s, verschlüsselt\n\nWiederherstellungscode:\n\n    %s\n\n", c.Path, c.ID, code)
	if sheetErr != nil {
		fmt.Printf("Druckblatt ließ sich nicht schreiben (%v). Den Code jetzt abschreiben und später backup-repo print-sheet ausführen.\n", sheetErr)
	} else {
		fmt.Printf("Druckblatt: %s\nDrucken, mit dem Code in den Tresor legen, die Datei danach löschen. Den Code zusätzlich im Passwortmanager speichern.\n\n", *sheet)
	}
	in, err := readCode("Zum Abschluss den Code erneut eingeben: ")
	if err == nil {
		err = confirmCode(*data, in)
	}
	if err != nil {
		return fmt.Errorf("%w; die Einrichtung ist offen, bis backup-repo verify-code den Code annimmt", err)
	}
	return nil
}

func confirmCode(data, code string) error {
	confirmed, err := backuprepo.VerifyCode(data, code)
	detail := "richtig"
	switch {
	case err != nil:
		detail = "falsch: " + err.Error()
	case confirmed:
		detail = "richtig, Einrichtung abgeschlossen"
	}
	c, _ := backuprepo.LoadConfig(data)
	if rerr := record(data, "backup-repo.verify-code", c.Path, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	if confirmed {
		fmt.Println("Code richtig. Die Einrichtung ist abgeschlossen.")
	} else {
		fmt.Println("Code richtig.")
	}
	return nil
}

// repoVerifyCmd: backup-repo verify-code
func repoVerifyCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo verify-code", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	if _, err := backuprepo.LoadConfig(*data); err != nil {
		return err
	}
	code, err := readCode("Wiederherstellungscode: ")
	if err != nil {
		return err
	}
	return confirmCode(*data, code)
}

// repoGuardianCmd: backup-repo guardian-key. Rüstet das Schlüsselpaar für
// die Guardian-Zertifikate nach (I24), für ein Repository von vor I24. Der
// private Teil ist danach nur mit dem Code lesbar.
func repoGuardianCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo guardian-key", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	c, err := backuprepo.LoadConfig(*data)
	if err != nil {
		return err
	}
	if _, err := backuprepo.GuardianKey(*data); err == nil {
		return errors.New("das Repository hat schon einen Schlüssel für die Guardian-Zertifikate")
	} else if !errors.Is(err, repo.ErrNoGuardianKey) {
		return err
	}
	unlock, err := backuprepo.Lock(*data)
	if err != nil {
		return err
	}
	defer unlock()
	code, err := readCode("Wiederherstellungscode: ")
	if err != nil {
		return err
	}
	if err := confirmCode(*data, code); err != nil {
		return err
	}
	pub, err := backuprepo.AddGuardianKey(*data, code)
	if err != nil {
		return err
	}
	if err := record(*data, "backup-repo.guardian-key", c.Path, "Schlüsselpaar angelegt, öffentlicher Teil "+pub[:16]+"…"); err != nil {
		return err
	}
	fmt.Println("Schlüssel für die Guardian-Zertifikate angelegt. Der Dienst nimmt ihn beim nächsten Blick der Wartung in die Sicherungs-Policy.")
	return nil
}

// repoSheetCmd: backup-repo print-sheet -sheet <datei.html>. Das Blatt gibt
// es nur gegen den Code; der Server speichert ihn nicht.
func repoSheetCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo print-sheet", flag.ExitOnError)
	data := dataFlag(fs)
	sheet := fs.String("sheet", "", "Druckblatt (HTML), nicht im Datenordner und nicht auf dem Volume des Repositorys")
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	c, err := backuprepo.LoadConfig(*data)
	if err != nil {
		return err
	}
	if err := backuprepo.CheckSheetPath(*data, c.Path, *sheet); err != nil {
		return err
	}
	code, err := readCode("Wiederherstellungscode: ")
	if err != nil {
		return err
	}
	if err := confirmCode(*data, code); err != nil {
		return err
	}
	if err := backuprepo.WriteSheet(*data, c, code, *sheet, time.Now()); err != nil {
		return err
	}
	if err := record(*data, "backup-repo.print-sheet", c.Path, *sheet); err != nil {
		return err
	}
	fmt.Printf("Druckblatt: %s\nNach dem Drucken die Datei löschen.\n", *sheet)
	return nil
}

// repoEncryptCmd: backup-repo encryption on|off (S13). Gilt für neu
// geschriebene Packs und Stände.
func repoEncryptCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo encryption", flag.ExitOnError)
	data := dataFlag(fs)
	// on|off darf vor oder nach den Schaltern stehen.
	if len(args) > 0 && (args[0] == "on" || args[0] == "off") {
		args = append(args[1:len(args):len(args)], args[0])
	}
	fs.Parse(args)
	if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
		return errors.New("backup-repo encryption on|off")
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	on := fs.Arg(0) == "on"
	c, err := backuprepo.SetEncrypt(*data, on)
	if err != nil {
		return err
	}
	detail := "an"
	if !on {
		detail = "aus"
	}
	if err := record(*data, "backup-repo.encryption", c.Path, detail); err != nil {
		return err
	}
	if on {
		fmt.Println("Verschlüsselung an, für alle neu geschriebenen Packs und Stände.")
	} else {
		fmt.Println("Verschlüsselung aus: Neue Packs und Stände sind ohne Schlüssel lesbar, für jeden mit Zugriff auf die Platte.")
	}
	return nil
}

func gib(n uint64) string { return fmt.Sprintf("%.1f GB", float64(n)/1e9) }

// repoStatusCmd: backup-repo status
func repoStatusCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo status", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	st, err := backuprepo.GetStatus(context.Background(), *data)
	if err != nil {
		return err
	}
	c := st.Config
	enc, done := "an", "abgeschlossen"
	if !c.Encrypt {
		enc = "AUS"
	}
	if !c.Confirmed {
		done = "OFFEN (backup-repo verify-code)"
	}
	fmt.Printf("Repository     %s\nID             %s\nVerschlüsselt  %s\nEinrichtung    %s\n", c.Path, c.ID, enc, done)
	if c.GuardianKey != "" {
		fmt.Printf("Guardian       Schlüssel %s… (nur mit dem Code lesbar)\n", c.GuardianKey[:16])
	} else {
		fmt.Println("Guardian       KEIN Schlüssel (backup-repo guardian-key)")
	}
	if st.Total > 0 {
		fmt.Printf("Platz          %s frei von %s (%.0f %%)\n", gib(st.Free), gib(st.Total), 100*float64(st.Free)/float64(st.Total))
	}
	if s := st.Stats; s != nil && s.Logical == 0 {
		fmt.Printf("Stände         %d\nDaten          noch keine\n", s.Snapshots)
	} else if s != nil {
		fmt.Printf("Stände         %d\nDaten          %s in allen Ständen, %s nach Deduplizierung (%.1f×), %s gespeichert (Kompression %.0f %%)\n",
			s.Snapshots, gib(uint64(s.Logical)), gib(uint64(s.Unique)), s.DedupFactor(), gib(uint64(s.Stored)), 100*s.CompressionSaving())
	} else if st.StatsError != nil {
		fmt.Printf("Index          nicht lesbar: %v\n", st.StatsError)
	}
	if p := st.Pending; p.Snapshots+p.Packs > 0 {
		fmt.Printf("Karenz         %d Stände, %d Packs (%s), backup-repo deleted\n", p.Snapshots, p.Packs, backuprepo.GB(p.Bytes))
	}
	fmt.Printf("Stichprobe     %s\nStruktur       %s\n", when(st.LastSample), when(st.LastStruct))
	if len(c.Copies) == 0 {
		fmt.Println("Zweite Kopie   keine: fällt F: aus, sind alle Stände weg")
	}
	for _, k := range c.Copies {
		age := ""
		if time.Since(k.Last) > 7*24*time.Hour {
			age = ", ÄLTER ALS 7 TAGE"
		}
		fmt.Printf("Zweite Kopie   %s, Stand %s, %d Packs (%s)%s\n", k.Path, when(k.Last), k.Packs, backuprepo.GB(k.Bytes), age)
	}
	for _, d := range st.Damaged {
		fmt.Printf("Beschädigt     Stand %s von PC %s, %d Chunks fehlen (seit %s)\n", d.ID, d.PC, d.Missing, d.Found.Local().Format("2006-01-02"))
	}
	for _, p := range st.Problems {
		fmt.Printf("Befund         %s\n", p)
	}
	return nil
}

// openRepoStore öffnet Repository und Index für die Befehle, die Stände
// lesen oder löschen.
//
// Es hält die Sperre der Wartung, bis done aufgerufen wird; läuft die
// Wartung gerade im Dienst, kommt backuprepo.ErrBusy. done schreibt auch
// die Befunde der Prüfung für die Benachrichtigung.
func openRepoStore(data string) (s *repo.Store, c backuprepo.Config, done func(), err error) {
	if err := requireDataDir(data); err != nil {
		return nil, c, nil, err
	}
	unlock, err := backuprepo.Lock(data)
	if err != nil {
		return nil, c, nil, err
	}
	s, c, rebuilt, err := backuprepo.Open(context.Background(), data)
	if err != nil {
		unlock()
		return nil, c, nil, err
	}
	if rebuilt != nil && rebuilt.Packs > 0 {
		fmt.Printf("Index aus dem Repository neu aufgebaut: %d Packs, %d Stände, %d in der Karenz\n", rebuilt.Packs, rebuilt.Snapshots, rebuilt.Deleted)
		for _, id := range rebuilt.DamagedPacks {
			fmt.Printf("Warnung: Pack %s beschädigt, nicht oder nur teilweise lesbar\n", id)
		}
	}
	return s, c, func() {
		// Befunde für die Benachrichtigung auffrischen (backuprepo.Problems).
		if err := backuprepo.UpdateHealth(context.Background(), data, s, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "Befunde nicht gespeichert:", err)
		}
		s.Index.Close()
		unlock()
	}, nil
}

// repoCleanupCmd: backup-repo cleanup. Läuft sonst täglich im Dienst.
func repoCleanupCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo cleanup", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	s, c, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	rule, err := backuprun.RetentionRules(context.Background(), st)
	st.Close()
	if err != nil {
		return err
	}
	rep, err := backuprepo.Cleanup(context.Background(), s, rule, time.Now(), time.Local)
	detail := rep.Summary()
	if err != nil {
		detail = "abgebrochen: " + err.Error() + "; " + detail
	}
	if rerr := record(*data, "backup-repo.cleanup", c.Path, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Println(strings.ReplaceAll(detail, "; ", "\n"))
	for _, id := range rep.Damaged {
		fmt.Printf("beschädigt: %s\n", id)
	}
	return nil
}

// repoDeletedCmd: backup-repo deleted listet die Stände in der Karenz.
func repoDeletedCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo deleted", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	s, _, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	dels, err := s.DeletedSnapshots(context.Background())
	if err != nil {
		return err
	}
	if len(dels) == 0 {
		fmt.Println("Keine Stände in der Karenz.")
		return nil
	}
	fmt.Printf("%-32s  %-32s  %-16s  %-16s  %s\n", "Stand", "PC", "vom", "endgültig ab", "Daten")
	for _, d := range dels {
		fmt.Printf("%-32s  %-32s  %-16s  %-16s  %s\n", d.ID, d.PC, d.Created.Local().Format("2006-01-02 15:04"),
			d.Deleted.Add(repo.DefaultGrace).Local().Format("2006-01-02 15:04"), backuprepo.GB(d.Size))
	}
	return nil
}

// repoUndeleteCmd: backup-repo undelete <stand> holt einen Stand aus der
// Karenz zurück.
func repoUndeleteCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo undelete", flag.ExitOnError)
	data := dataFlag(fs)
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(args[1:len(args):len(args)], args[0])
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("backup-repo undelete <stand>")
	}
	id, err := backup.ParseID(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("Stand: %w", err)
	}
	s, c, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	ctx := context.Background()
	snap, again, err := backuprepo.Undelete(ctx, s, id, func(pc backup.ID) ([]string, error) { return st.RemovedPaths(ctx, pc.String()) })
	st.Close()
	if err != nil && snap.ID == (backup.ID{}) {
		return err
	}
	detail := fmt.Sprintf("Stand %s von PC %s", snap.ID, snap.PC)
	if again > 0 {
		detail += fmt.Sprintf("; %d entfernte Pfade darin erneut entfernt (I20)", again)
	}
	if err != nil {
		detail += "; Fehler: " + err.Error()
	}
	if rerr := record(*data, "backup-repo.undelete", c.Path, detail); rerr != nil {
		return rerr
	}
	if err != nil {
		return err
	}
	if again > 0 {
		fmt.Printf("%d früher entfernte Pfade waren noch im Stand und sind wieder entfernt.\n", again)
	}
	fmt.Printf("Stand %s ist zurück. Die Regel der Aufbewahrung kann ihn beim nächsten Aufräumen erneut löschen.\n", snap.ID)
	return nil
}

// repoDeletePCCmd: backup-repo delete-pc <pc> verschiebt alle Stände eines
// gesperrten oder gelöschten PCs in die Karenz (I19). Von selbst löscht
// WinFleet sie nie. Bestätigt wird mit dem Namen des PCs, bei einem schon
// gelöschten PC mit seiner ID, weil der Name dann nicht mehr bekannt ist.
func repoDeletePCCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo delete-pc", flag.ExitOnError)
	data := dataFlag(fs)
	given := fs.String("confirm", "", "Name des PCs (bei gelöschtem PC die ID) statt der Rückfrage")
	// Flags vor und nach der ID.
	var rest []string
	for fs.Parse(args); fs.NArg() > 0; fs.Parse(args) {
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if len(rest) != 1 {
		return errors.New("backup-repo delete-pc <pc>")
	}
	pc, err := backup.ParseID(rest[0])
	if err != nil {
		return fmt.Errorf("PC: %w", err)
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	a, err := st.GetAgent(ctx, pc.String())
	st.Close()
	name, what := pc.String(), "ID"
	switch {
	case err == nil && a.Status != store.StatusRevoked:
		return fmt.Errorf("%s (%s) ist nicht gesperrt: Sicherungen löschen geht nur bei gesperrten oder gelöschten PCs", a.Hostname, a.ID)
	case err == nil:
		name, what = a.Hostname, "Namen des PCs"
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	s, _, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	snaps, err := backuprepo.SnapshotsOf(ctx, s, pc)
	if err != nil {
		return err
	}
	if len(snaps.IDs) == 0 {
		fmt.Printf("Keine Stände von %s im Repository.\n", name)
		return nil
	}
	fmt.Printf("%s: %d Stände, %s Daten, der neueste vom %s.\n", name, len(snaps.IDs), backuprepo.GB(snaps.Size),
		snaps.Newest.Local().Format("2006-01-02 15:04"))
	fmt.Printf("Sie kommen in die Karenz und sind nach %d Tagen mit dem nächsten Aufräumen endgültig weg.\n", int(repo.DefaultGrace.Hours()/24))
	answer := *given
	if answer == "" {
		fmt.Fprintf(os.Stderr, "Zur Bestätigung den %s eingeben (%s): ", what, name)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		answer = line
	}
	if !strings.EqualFold(strings.TrimSpace(answer), name) {
		return errors.New("Bestätigung stimmt nicht, nichts gelöscht")
	}
	_, err = backuprepo.DeletePC(ctx, s, pc, time.Now())
	detail := fmt.Sprintf("%s: %d Stände in die Karenz, %s", name, len(snaps.IDs), backuprepo.GB(snaps.Size))
	if err != nil {
		detail = "abgebrochen: " + err.Error() + "; " + detail
	}
	if rerr := record(*data, "backup-repo.delete-pc", pc.String(), detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%d Stände in der Karenz. Bis zum endgültigen Löschen holt „backup-repo undelete <stand>“ jeden zurück (Liste mit „backup-repo deleted“).\n", len(snaps.IDs))
	return nil
}

func when(t time.Time) string {
	if t.IsZero() {
		return "noch nie"
	}
	return t.Local().Format("2006-01-02 15:04")
}

// repoCheckCmd: backup-repo check [-structure | -all] [-percent 5]. Läuft
// sonst wöchentlich (Stichprobe) und monatlich (Struktur) im Dienst.
func repoCheckCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo check", flag.ExitOnError)
	data := dataFlag(fs)
	structure := fs.Bool("structure", false, "Struktur aller Stände prüfen, ohne die Daten zu lesen")
	all := fs.Bool("all", false, "alle Packs vollständig lesen")
	percent := fs.Float64("percent", 100*repo.DefaultSample, "Anteil der Packs für die Stichprobe in Prozent")
	fs.Parse(args)
	if *structure && *all {
		return errors.New("-structure und -all schließen sich aus")
	}
	if *percent <= 0 || *percent > 100 {
		return errors.New("-percent: mehr als 0 bis 100")
	}
	s, c, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	kind, name := backuprepo.CheckSample, "Stichprobe"
	switch {
	case *structure:
		kind, name = backuprepo.CheckStructure, "Struktur"
	case *all:
		kind, name = backuprepo.CheckAll, "alle Packs"
	}
	rep, err := backuprepo.Check(context.Background(), s, kind, *percent/100, time.Now())
	detail := name + ": " + backuprepo.CheckSummary(rep)
	if err != nil {
		detail = name + " abgebrochen: " + err.Error()
	}
	if rerr := record(*data, "backup-repo.check", c.Path, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Println(strings.ReplaceAll(detail, "; ", "\n"))
	for _, id := range rep.MissingPacks {
		fmt.Printf("Pack-Datei fehlt: %s\n", id)
	}
	for _, id := range rep.BadPacks {
		fmt.Printf("Pack beschädigt: %s\n", id)
	}
	for _, id := range rep.BadFiles {
		fmt.Printf("Stand unlesbar: %s\n", id)
	}
	for _, d := range rep.Damaged {
		fmt.Printf("Stand %s von PC %s: %d Chunks fehlen, der nächste Lauf lädt sie neu hoch, wenn die Dateien noch da sind\n", d.ID, d.PC, d.Missing)
	}
	if !rep.OK() {
		return errors.New("die Prüfung hat Schäden gefunden")
	}
	return nil
}

// requireStopped lehnt ab, solange der Dienst läuft: Er schreibt sonst
// weiter ins alte Repository.
func requireStopped() error {
	running, err := serviceRunning()
	if err != nil {
		return fmt.Errorf("Zustand des Dienstes unbekannt (%v); als Administrator ausführen", err)
	}
	if running {
		return errors.New("der Dienst läuft; erst anhalten: sc stop winfleet-server")
	}
	return nil
}

// repoMoveCmd: backup-repo move -path <ordner> (I6).
func repoMoveCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo move", flag.ExitOnError)
	data := dataFlag(fs)
	path := fs.String("path", "", "neuer Ordner des Repositorys: leer, oder mit demselben Repository (anderer Laufwerksbuchstabe, zweite Kopie)")
	fs.Parse(args)
	if *path == "" {
		return errors.New("-path fehlt")
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	if err := requireStopped(); err != nil {
		return err
	}
	unlock, err := backuprepo.Lock(*data)
	if err != nil {
		return err
	}
	defer unlock()
	rep, err := backuprepo.Move(context.Background(), *data, *path)
	detail := fmt.Sprintf("von %s nach %s", rep.From, rep.To)
	switch {
	case err != nil:
		detail += " abgebrochen: " + err.Error()
	case rep.Repointed:
		detail += ", nur umgestellt, Index wird neu aufgebaut"
	default:
		detail += fmt.Sprintf(", %d Dateien (%s) kopiert und geprüft", rep.Copied, backuprepo.GB(rep.Bytes))
	}
	if rerr := record(*data, "backup-repo.move", rep.To, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Println("Umgezogen " + detail + ".")
	if !rep.Repointed {
		fmt.Printf("Der alte Ordner %s bleibt liegen. Nach einer Prüfung (backup-repo check -structure) von Hand löschen.\n", rep.From)
	}
	fmt.Println("Den Dienst danach wieder starten: sc start winfleet-server")
	return nil
}

// repoCopyCmd: backup-repo copy -to <ziel> [-purge-now] [-confirm-delete n]
// [-delay-days 30] (I9, I21).
func repoCopyCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo copy", flag.ExitOnError)
	data := dataFlag(fs)
	to := fs.String("to", "", "Ordner der zweiten Kopie, nicht auf dem Volume des Repositorys")
	purge := fs.Bool("purge-now", false, "auf F: gelöschte Packs und Stände sofort löschen, ohne Verzögerung (DSGVO, I20)")
	confirm := fs.Int("confirm-delete", -1, "bestätigt die Zahl der zu löschenden Packs, wenn es mehr als 20 % sind")
	days := fs.Int("delay-days", 30, "so lange bleibt auf der Kopie, was auf F: fehlt")
	fs.Parse(args)
	if *to == "" {
		return errors.New("-to fehlt")
	}
	if *days < 1 || *days > 3650 {
		return errors.New("-delay-days: 1 bis 3650")
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	unlock, err := backuprepo.Lock(*data)
	if err != nil {
		return err
	}
	defer unlock()
	rep, err := backuprepo.Copy(context.Background(), *data, *to, backuprepo.CopyOptions{
		Now: time.Now(), Delay: time.Duration(*days) * 24 * time.Hour, PurgeNow: *purge, ConfirmDelete: *confirm})
	detail := fmt.Sprintf("%d Dateien (%s) übertragen und geprüft, %d unverändert; %d gelöscht (%d Packs, %s); %d warten auf das Ende der Verzögerung; Kopie: %d Packs (%s)",
		rep.Copied, backuprepo.GB(rep.Bytes), rep.Unchanged, rep.Deleted, rep.DeletedPacks, backuprepo.GB(rep.Freed), rep.Waiting, rep.Packs, backuprepo.GB(rep.PackBytes))
	if *purge {
		detail = "sofort löschen (-purge-now); " + detail
	}
	if *confirm >= 0 {
		detail = fmt.Sprintf("Löschen von %d Packs bestätigt; ", *confirm) + detail
	}
	switch {
	case errors.Is(err, backuprepo.ErrMassDelete):
		detail = "übertragen, Löschen angehalten: " + err.Error() + "; " + detail
	case err != nil && rep.Copied == 0 && rep.Deleted == 0:
		detail = "abgebrochen: " + err.Error()
	case err != nil:
		detail = "abgebrochen: " + err.Error() + "; " + detail
	}
	target := rep.To
	if target == "" {
		target = *to
	}
	if rerr := record(*data, "backup-repo.copy", target, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Println(strings.ReplaceAll(detail, "; ", "\n"))
	return nil
}
