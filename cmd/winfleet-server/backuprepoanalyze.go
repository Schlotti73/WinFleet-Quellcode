package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// repoAnalyzeCmd: backup-repo analyze [<pc> [<pc>]] [-top 20]. Zeigt, was
// PCs gemeinsam haben, für die Hochrechnung nach dem Pilot
// (Datensicherung-Plan, Abschnitt 13). Ohne PC nur aus dem Index, mit einem
// PC auch den Inhalt seines letzten Stands, mit zweien dazu den Vergleich.
// Ändert nichts, deshalb wie ls und status ohne Eintrag im Audit-Log.
func repoAnalyzeCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo analyze", flag.ExitOnError)
	data := dataFlag(fs)
	top := fs.Int("top", 20, "Zeilen je Tabelle")
	// Flags vor und nach den PCs.
	var want []string
	for fs.Parse(args); fs.NArg() > 0; fs.Parse(args) {
		want, args = append(want, fs.Arg(0)), fs.Args()[1:]
	}
	if len(want) > 2 {
		return errors.New("höchstens zwei PCs: backup-repo analyze [<pc> [<pc>]]")
	}
	if *top < 1 {
		return errors.New("-top muss mindestens 1 sein")
	}
	if err := requireDataDir(*data); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return err
	}
	var pcs []backup.ID
	for _, w := range want {
		pc, err := findPC(agents, w)
		if err != nil {
			return err
		}
		if slices.Contains(pcs, pc) {
			return errors.New("zweimal derselbe PC")
		}
		pcs = append(pcs, pc)
	}
	s, _, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()

	name := func(pc backup.ID) string {
		for _, a := range agents {
			if a.ID == pc.String() {
				return a.Hostname
			}
		}
		return pc.String()
	}
	if err := printUsage(ctx, s, name); err != nil {
		return err
	}
	var as []backuprepo.Analysis
	for _, pc := range pcs {
		a, err := backuprepo.Analyze(ctx, s, pc)
		if errors.Is(err, repo.ErrNotFound) {
			return fmt.Errorf("%s hat keinen Stand im Repository", name(pc))
		}
		if err != nil {
			return err
		}
		printAnalysis(name(pc), a, *top)
		if err := printExcluded(ctx, st, pc, *top); err != nil {
			return err
		}
		as = append(as, a)
	}
	if len(as) == 2 {
		m := backuprepo.ComparePaths(as[0], as[1])
		fmt.Printf("\nGleiche Pfade in den letzten Ständen von %s und %s (Größe bei %s)\n", name(pcs[0]), name(pcs[1]), name(pcs[0]))
		w := table()
		for _, r := range []struct {
			what string
			backuprepo.Count
		}{{"gleicher Inhalt", m.Same}, {"gleiche Größe, anderer Inhalt", m.SameSize}, {"andere Größe", m.Different}} {
			fmt.Fprintf(w, "%d Dateien\t%s\t  %s\n", r.Files, gb2(r.Size), r.what)
		}
		w.Flush()
	}
	return nil
}

// findPC sucht einen PC nach Name oder ID. Ein gelöschter PC geht nur mit
// seiner ID, sein Name ist nicht mehr bekannt.
func findPC(agents []store.Agent, s string) (backup.ID, error) {
	var ids []string
	for _, a := range agents {
		if strings.EqualFold(a.Hostname, s) {
			ids = append(ids, a.ID)
		}
	}
	switch len(ids) {
	case 1:
		return backup.ParseID(ids[0])
	case 0:
		if id, err := backup.ParseID(s); err == nil {
			return id, nil
		}
		return backup.ID{}, fmt.Errorf("kein PC mit dem Namen oder der ID %q", s)
	}
	return backup.ID{}, fmt.Errorf("mehrere PCs heißen %q, bitte die ID angeben: %s", s, strings.Join(ids, ", "))
}

// table richtet Zahlen rechts aus. Die letzte Spalte ohne Tabulator dahinter
// bleibt linksbündig, dort stehen die Namen.
func table() *tabwriter.Writer {
	return tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', tabwriter.AlignRight)
}

// gb2 zeigt auch kleine Anteile, die bei einer Nachkommastelle verschwänden.
func gb2(n int64) string { return fmt.Sprintf("%.2f GB", float64(n)/1e9) }

func printUsage(ctx context.Context, s *repo.Store, name func(backup.ID) string) error {
	pcs, levels, err := s.Index.Usage(ctx)
	if err != nil {
		return err
	}
	if len(pcs) == 0 {
		fmt.Println("Noch kein Stand im Repository.")
		return nil
	}
	slices.SortStableFunc(pcs, func(a, b repo.PCUsage) int {
		return strings.Compare(strings.ToLower(name(a.PC)), strings.ToLower(name(b.PC)))
	})
	fmt.Println("Je PC, alle Stände, jeder Chunk einmal")
	w := table()
	fmt.Fprintln(w, "nur dieser PC\tkomprimiert\tgemeinsam\tkomprimiert\t  PC")
	for _, u := range pcs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t  %s\n", gb2(u.Own.Raw), gb2(u.Own.Stored), gb2(u.Shared.Raw), gb2(u.Shared.Stored), name(u.PC))
	}
	w.Flush()
	fmt.Println("\nGenutzt von so vielen PCs, jeder Chunk einmal")
	w = table()
	fmt.Fprintln(w, "PCs\tChunks\tDaten\tkomprimiert\t")
	for _, l := range levels {
		fmt.Fprintf(w, "%d\t%d\t%s\t%s\t\n", l.PCs, l.Chunks, gb2(l.Raw), gb2(l.Stored))
	}
	return w.Flush()
}

func printAnalysis(name string, a backuprepo.Analysis, top int) {
	t := a.Total
	fmt.Printf("\n%s, letzter Stand %s vom %s\n", name, a.Snapshot.ID, when(a.Snapshot.Created))
	fmt.Printf("%d Dateien, %s; nur dieser PC %s, gemeinsam %s (vor der Kompression)\n", t.Files, gb2(t.Size), gb2(t.Own.Raw), gb2(t.Shared.Raw))
	fmt.Printf("Dateien bis 128 KiB: %d, %s, davon gemeinsam %s\n", a.Small.Files, gb2(a.Small.Size), gb2(a.Small.Shared.Raw))
	show := func(title string, gs []backuprepo.Group) {
		fmt.Printf("\n%s, %s\n", name, title)
		w := table()
		fmt.Fprintln(w, "Dateien\tGröße\tnur dieser PC\tgemeinsam\t")
		for _, g := range gs[:min(top, len(gs))] {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t  %s\n", g.Files, gb2(g.Size), gb2(g.Own.Raw), gb2(g.Shared.Raw), g.Name)
		}
		w.Flush()
		if n := len(gs) - top; n > 0 {
			fmt.Printf("… %d weitere, mehr mit -top\n", n)
		}
	}
	show("größte Ordner", a.Folders)
	if sh := backuprepo.MostShared(a.Folders); len(sh) > 0 {
		show("Ordner mit den meisten gemeinsamen Daten", sh)
	}
	show("Dateiarten", a.Types)
}

// printExcluded zeigt, was der letzte Lauf mit Stand ausgenommen hat.
func printExcluded(ctx context.Context, st *store.Store, pc backup.ID, top int) error {
	run, err := st.LastBackupDone(ctx, pc.String())
	if errors.Is(err, store.ErrNotFound) {
		return nil // PC gelöscht, seine Läufe mit ihm
	}
	if err != nil {
		return err
	}
	b, err := st.BackupRunReport(ctx, run.ID)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	var rep protocol.BackupReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return fmt.Errorf("Bericht des Laufs %s: %w", run.ID, err)
	}
	backuprepo.SortExcluded(rep.Excluded)
	fmt.Printf("\nAusgenommen im Lauf vom %s\n", when(run.StartedAt))
	w := table()
	for _, e := range rep.Excluded[:min(top, len(rep.Excluded))] {
		files, size := fmt.Sprintf("%d Dateien", e.Files), gb2(e.Bytes)
		if e.NotCounted() {
			files, size = "", "nicht gezählt"
		}
		fmt.Fprintf(w, "%s\t%s\t  %s\n", files, size, backuprepo.MaskProfiles(e.Label))
	}
	return w.Flush()
}
