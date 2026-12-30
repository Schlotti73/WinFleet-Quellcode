package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// UpdateLifetime ist die Laufzeit eines agent.update-Auftrags.
const UpdateLifetime = 24 * time.Hour

func openRepo(data string) *releases.Repo {
	key, _ := trust.ReleaseKey()
	reserve, _ := trust.ReserveKey()
	return &releases.Repo{Dir: filepath.Join(data, "releases"), Key: key, Reserve: reserve}
}

// releaseCmd: release import|approve|withdraw|cleanup.
func releaseCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("release import|approve|withdraw|cleanup …")
	}
	switch args[0] {
	case "import":
		return releaseImport(args[1:])
	case "cleanup":
		return releaseCleanup(args[1:])
	case "approve", "withdraw":
		fs := flag.NewFlagSet("release "+args[0], flag.ExitOnError)
		data := dataFlag(fs)
		fs.Parse(args[1:])
		if fs.NArg() != 1 {
			return errors.New("genau eine Version nötig")
		}
		st, err := openStore(*data)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.SetReleaseApproval(context.Background(), cliActor, fs.Arg(0), args[0] == "approve", time.Now()); err != nil {
			return err
		}
		fmt.Println("gespeichert")
		return nil
	}
	return errors.New("release import|approve|withdraw|cleanup …")
}

func releaseImport(args []string) error {
	fs := flag.NewFlagSet("release import", flag.ExitOnError)
	data := dataFlag(fs)
	skip := fs.Bool("skip-verify", false, "nur VM-Probe: ohne Prüfung von Signatur und Dateien importieren")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("genau ein Release-Ordner nötig")
	}
	if *skip {
		fmt.Fprintln(os.Stderr, "ACHTUNG: Import ohne Prüfung. Nur für VM-Proben; die Agents prüfen trotzdem selbst.")
	}
	// Vor der Sperre, denn die legt einen Ordner an.
	if err := checkDataDir(*data); err != nil {
		return err
	}
	// Nicht zugleich mit einer Installation oder dem Aufräumen des Dienstes.
	unlock, err := lockInstall(*data)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	_, err = importReleaseDir(context.Background(), st, openRepo(*data), fs.Arg(0), *skip, cliActor, os.Stdout)
	return err
}

// releaseCleanup: release cleanup [-dry-run], dasselbe wie täglich im Dienst.
func releaseCleanup(args []string) error {
	fs := flag.NewFlagSet("release cleanup", flag.ExitOnError)
	data := dataFlag(fs)
	dry := fs.Bool("dry-run", false, "nichts löschen, nur nennen, was gelöscht würde")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	rep, err := cleanupReleases(context.Background(), *data, st, cliActor, time.Now(), *dry)
	if *dry {
		fmt.Println("Würde löschen:", rep.Summary())
	} else {
		fmt.Println("Gelöscht:", rep.Summary())
	}
	return err
}

// cleanupReleases löscht alte Agent-Versionen (releases.Cleanup), nie
// während einer Installation oder eines Tauschs.
func cleanupReleases(ctx context.Context, data string, st *store.Store, a store.Actor, now time.Time, dry bool) (releases.CleanupReport, error) {
	unlock, err := lockInstall(data)
	if err != nil {
		return releases.CleanupReport{}, err
	}
	defer unlock()
	if s, err := update.LoadSwap(data); err != nil {
		return releases.CleanupReport{}, err
	} else if s != nil && s.Phase == update.PhaseRunning && now.Sub(s.Started) < time.Hour {
		return releases.CleanupReport{}, errors.New("der Server wird gerade getauscht")
	}
	return openRepo(data).Cleanup(ctx, st, a, now, dry)
}

// importReleaseDir übernimmt einen Release-Ordner in Ablage und Datenbank:
// Schlüsselwechsel, Laufzeitpakete, Agents und Setups. Kommandozeile, Menü
// und Update aus einem Paket nutzen denselben Weg. Danach löscht es, was
// niemand mehr braucht. Der Aufrufer hält die Sperre der Installation.
func importReleaseDir(ctx context.Context, st *store.Store, repo *releases.Repo, dir string, skip bool, actor store.Actor, out io.Writer) (releases.Imported, error) {
	imp, err := repo.Import(dir, skip)
	now := time.Now()
	// Schlüsselwechsel gelten, sobald sie abgelegt sind, auch wenn der Rest
	// des Ordners danach scheitert; ins Audit-Log gehören sie dann trotzdem.
	if imp.KeyChanges > 0 {
		if rerr := st.Record(ctx, actor, "release.keychange", "", fmt.Sprintf("%d Schlüsselwechsel übernommen", imp.KeyChanges), now); rerr != nil && err == nil {
			err = rerr
		}
		fmt.Fprintf(out, "%d Schlüsselwechsel übernommen; Agents wechseln beim nächsten Agent-Update\n", imp.KeyChanges)
	}
	if err != nil {
		return imp, err
	}
	for _, v := range imp.Resigned {
		if err := st.Record(ctx, actor, "release.resign", "runtime "+v, "Manifest mit dem geltenden Schlüssel neu signiert übernommen", now); err != nil {
			return imp, err
		}
		fmt.Fprintf(out, "Laufzeitpaket %s: Manifest mit dem geltenden Schlüssel neu signiert übernommen\n", v)
	}
	// Erst die Laufzeitpakete, damit ein Agent-Release nie auf ein
	// unbekanntes verweist.
	for _, r := range imp.Runtimes {
		added, err := st.AddRuntimeRelease(ctx, actor, r, now)
		if err != nil {
			return imp, fmt.Errorf("Laufzeitpaket %s: %w", r.Version, err)
		}
		fmt.Fprintf(out, "Laufzeitpaket %s %s\n", r.Version, map[bool]string{true: "importiert", false: "schon vorhanden"}[added])
	}
	for _, a := range imp.Agents {
		added, err := st.AddAgentRelease(ctx, actor, a, imp.Verified, now)
		if err != nil {
			return imp, fmt.Errorf("Agent %s: %w", a.Version, err)
		}
		fmt.Fprintf(out, "Agent %s (ab %s, Laufzeitpaket %s) %s\n", a.Version, a.MinVersion, a.Runtime.Version,
			map[bool]string{true: "importiert", false: "schon vorhanden"}[added])
	}
	for _, s := range imp.Setups {
		if err := st.Record(ctx, actor, "setup.import", "setup:"+s.Version,
			fmt.Sprintf("%s, %d Byte, SHA-256 %s", s.File, s.Size, s.SHA256), now); err != nil {
			return imp, err
		}
		fmt.Fprintf(out, "Setup %s importiert\n  SHA-256 %s\n", s.File, s.SHA256)
	}
	for _, m := range imp.Skipped {
		fmt.Fprintln(out, m)
	}
	// Mit der neuen Version sind ältere entbehrlich (E44). Ein Fehler hält den
	// Import nicht auf, der Dienst räumt täglich auf.
	if len(imp.Agents) > 0 {
		rep, err := repo.Cleanup(ctx, st, actor, now, false)
		if !rep.Empty() {
			fmt.Fprintln(out, "Nicht mehr gebraucht, gelöscht:", rep.Summary())
		}
		if err != nil {
			fmt.Fprintln(out, "Alte Agent-Versionen bleiben bis zum täglichen Aufräumen:", err)
		}
	}
	return imp, nil
}

func releasesCmd(args []string) error {
	fs := flag.NewFlagSet("releases", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	agents, err := st.AgentReleases(ctx)
	if err != nil {
		return err
	}
	rts, err := st.RuntimeReleases(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "AGENT\tAB\tLAUFZEIT\tGEPRÜFT\tFREIGEGEBEN\tIMPORTIERT")
	for _, a := range agents {
		appr := "-"
		if !a.ApprovedAt.IsZero() {
			appr = a.ApprovedAt.Local().Format("2006-01-02 15:04") + " " + a.ApprovedBy
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\t%s\n", a.Version, a.MinVersion, a.Runtime.Version, a.Verified, appr, a.ImportedAt.Local().Format("2006-01-02 15:04"))
	}
	fmt.Fprintln(w, "\nLAUFZEITPAKET\tPOWERSHELL\tMODUL\tGRÖSSE\tIMPORTIERT")
	for _, r := range rts {
		fmt.Fprintf(w, "%s\t%s\t%s\t%.1f MB\t%s\n", r.Version, r.PwshVersion, r.ModuleVersion, float64(r.Size)/(1<<20), r.ImportedAt.Local().Format("2006-01-02 15:04"))
	}
	return w.Flush()
}

// updateCmd legt agent.update für einzelne PCs an (gestaffelt ausrollen:
// erst einzelne PCs, dann den Rest).
func updateCmd(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if fs.NArg() < 2 {
		return errors.New("Version und mindestens eine Agent-ID nötig")
	}
	version := fs.Arg(0)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, now := context.Background(), time.Now()
	if _, err := st.GetAgentRelease(ctx, version); errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("Release %s ist nicht importiert", version)
	} else if err != nil {
		return err
	}
	for _, id := range fs.Args()[1:] {
		c, err := protocol.NewCommand(protocol.NewID(), protocol.CmdAgentUpdate, protocol.AgentUpdateParams{Version: version}, now, UpdateLifetime)
		if err != nil {
			return err
		}
		if err := st.EnqueueJob(ctx, cliActor, id, c, now); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		fmt.Println(id, c.ID)
	}
	return nil
}
