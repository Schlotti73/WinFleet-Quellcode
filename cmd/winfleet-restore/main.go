// Command winfleet-restore liest ein Repository der Datensicherung ohne
// Server (S14): von F:, einer zweiten Kopie oder einer angesteckten Platte,
// nur lesend, mit dem Wiederherstellungscode. Den Index baut es in einem
// eigenen Ordner neu auf; ins Repository schreibt es nichts.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
)

// Version setzt der Build.
var Version = "dev"

const usage = `winfleet-restore ` + "%s" + ` – Datensicherung von WinFleet ohne Server lesen

  winfleet-restore list    -repo <ordner>
  winfleet-restore ls      -repo <ordner> <stand> [pfad]
  winfleet-restore restore -repo <ordner> -to <zielordner> <stand> [pfad]

Virtuelle Maschinen eines Hyper-V-Hosts, als Administrator:

  winfleet-restore vms      -repo <ordner> <stand>
  winfleet-restore vm       -repo <ordner> -to <zielordner> [-rebuild] <stand> <vm>
  winfleet-restore vm-files -repo <ordner> -to <zielordner> <stand> <vm>

vm holt eine VM (Name oder ID) in den Zielordner und importiert sie in das
Hyper-V dieses PCs; von dort läuft sie auch, der Ordner bleibt also. Mit
-rebuild entsteht sie als neue VM aus ihrer Beschreibung. vm-files kopiert
nur ihre Festplatten und hängt sie schreibgeschützt ein, für einzelne Dateien.

Der Wiederherstellungscode wird abgefragt (ohne Terminal: eine Zeile von der
Standardeingabe) und nirgends gespeichert. -index <datei> hält den Index für
weitere Aufrufe fest, sonst entsteht er bei jedem Aufruf neu in einem
temporären Ordner. Der Zielordner muss fehlen oder leer sein.
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprintf(stdout, usage, Version)
		return nil
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("winfleet-restore "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("repo", "", `Ordner des Repositorys, etwa F:\WinFleet-Backup`)
	index := fs.String("index", "", "Datei für den Index, bleibt nach dem Aufruf liegen")
	to := fs.String("to", "", "Zielordner für restore, vm und vm-files, leer oder neu")
	rebuild := fs.Bool("rebuild", false, "vm: als neue VM aus der Beschreibung aufbauen statt importieren")
	// Flags vor und nach den übrigen Angaben.
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if *root == "" {
		return errors.New("-repo fehlt")
	}
	switch cmd {
	case "list":
		if len(rest) != 0 {
			return errors.New("list nimmt nur -repo")
		}
	case "ls":
		if len(rest) < 1 || len(rest) > 2 {
			return errors.New("ls <stand> [pfad]")
		}
	case "restore":
		if len(rest) < 1 || len(rest) > 2 || *to == "" {
			return errors.New("restore -to <zielordner> <stand> [pfad]")
		}
	case "vms":
		if len(rest) != 1 {
			return errors.New("vms <stand>")
		}
	case "vm", "vm-files":
		if len(rest) != 2 || *to == "" {
			return fmt.Errorf("%s -to <zielordner> <stand> <vm>", cmd)
		}
		if err := needAdmin(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unbekannter Befehl %q", cmd)
	}
	in := bufio.NewReader(stdin)
	code, err := readCode(stdin, in, stderr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	s, done, err := open(ctx, *root, code, *index, stderr)
	if err != nil {
		return err
	}
	defer done()
	switch cmd {
	case "list":
		return list(s, stdout)
	case "ls":
		return ls(ctx, s, rest, stdout)
	case "vms":
		return listVMs(ctx, s, rest, stdout)
	case "vm":
		return importVM(ctx, s, code, rest, *to, *rebuild, stdout, stderr)
	case "vm-files":
		return mountVM(ctx, s, rest, *to, func(ctx context.Context) error { return waitEnter(ctx, in) }, stdout, stderr)
	default:
		return restore(ctx, s, rest, *to, stdout)
	}
}

// needAdmin prüft die Rechte; Tests ersetzen es.
var needAdmin = requireAdmin

// waitEnter wartet auf die Eingabetaste oder Strg+C.
func waitEnter(ctx context.Context, in *bufio.Reader) error {
	done := make(chan struct{})
	go func() {
		in.ReadString('\n')
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

// readCode liest den Code ohne Echo.
func readCode(stdin io.Reader, in *bufio.Reader, stderr io.Writer) (string, error) {
	fmt.Fprint(stderr, "Wiederherstellungscode: ")
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		return strings.TrimSpace(string(b)), err
	}
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("kein Code eingegeben")
	}
	fmt.Fprintln(stderr)
	return strings.TrimSpace(line), nil
}

// open öffnet das Repository mit dem Code und baut den Index auf.
func open(ctx context.Context, root, code, index string, stderr io.Writer) (*repo.Store, func(), error) {
	r, _, err := repo.OpenWithCode(root, code)
	if err != nil {
		return nil, nil, fmt.Errorf("Repository öffnen: %w", err)
	}
	cleanup := func() {}
	fresh := true
	if index == "" {
		dir, err := os.MkdirTemp("", "winfleet-restore-")
		if err != nil {
			return nil, nil, err
		}
		index, cleanup = filepath.Join(dir, "backup.db"), func() { os.RemoveAll(dir) }
	} else if _, err := os.Stat(index); err == nil {
		fresh = false
	}
	x, err := repo.OpenIndex(ctx, index, r.ID())
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("Index %s: %w", index, err)
	}
	s := repo.NewStore(r, x)
	done := func() { x.Close(); cleanup() }
	start := time.Now()
	if fresh {
		fmt.Fprintln(stderr, "Index wird aufgebaut …")
		rep, err := s.Rebuild(ctx)
		if err != nil {
			done()
			return nil, nil, fmt.Errorf("Index aufbauen: %w", err)
		}
		fmt.Fprintf(stderr, "Index: %d Packs, %d Chunks, %d Stände in %s\n", rep.Packs, rep.Blobs, rep.Snapshots, time.Since(start).Round(time.Second))
		for _, id := range rep.DamagedPacks {
			fmt.Fprintf(stderr, "Warnung: Pack %s beschädigt, nicht oder nur teilweise lesbar\n", id)
		}
		for _, id := range rep.DamagedSnapshots {
			fmt.Fprintf(stderr, "Warnung: Stand %s beschädigt\n", id)
		}
	} else if added, err := s.Reconcile(ctx); err != nil {
		done()
		return nil, nil, fmt.Errorf("Index abgleichen: %w", err)
	} else if len(added) > 0 {
		fmt.Fprintf(stderr, "Index: %d neue Packs nachgetragen\n", len(added))
	}
	return s, done, nil
}

// list nennt die Stände je PC aus den Dateien des Repositorys.
func list(s *repo.Store, w io.Writer) error {
	ids, err := s.Repo.ListSnapshots()
	if err != nil {
		return err
	}
	var snaps []repo.Snapshot
	for _, id := range ids {
		snap, err := s.Repo.ReadSnapshot(id)
		if err != nil {
			fmt.Fprintf(w, "Stand %s nicht lesbar: %v\n", id, err)
			continue
		}
		snaps = append(snaps, snap)
	}
	slices.SortFunc(snaps, func(a, b repo.Snapshot) int {
		if c := strings.Compare(a.PC.String(), b.PC.String()); c != 0 {
			return c
		}
		return a.Created.Compare(b.Created)
	})
	var pc backup.ID
	for _, sn := range snaps {
		if sn.PC != pc {
			pc = sn.PC
			fmt.Fprintf(w, "\nPC %s\n", pc)
		}
		fmt.Fprintf(w, "  %s  %s  %d Dateien, %s\n", sn.ID, sn.Created.Local().Format("02.01.2006 15:04"), sn.Files, sizeText(sn.Size))
	}
	if len(snaps) == 0 {
		fmt.Fprintln(w, "Keine Stände.")
	}
	return nil
}

// target liest Stand und Pfad und sucht den Eintrag.
func target(ctx context.Context, s *repo.Store, rest []string) (repo.Snapshot, backuprepo.Item, error) {
	id, err := backup.ParseID(rest[0])
	if err != nil {
		return repo.Snapshot{}, backuprepo.Item{}, fmt.Errorf("Stand: %w", err)
	}
	snap, err := s.Repo.ReadSnapshot(id)
	if err != nil {
		return snap, backuprepo.Item{}, fmt.Errorf("Stand %s: %w", id, err)
	}
	path := ""
	if len(rest) == 2 {
		path = rest[1]
	}
	it, err := backuprepo.Resolve(ctx, s, snap.PC, id, path)
	return snap, it, err
}

func ls(ctx context.Context, s *repo.Store, rest []string, w io.Writer) error {
	snap, it, err := target(ctx, s, rest)
	if err != nil {
		return err
	}
	if it.ID != 0 && !it.IsContainer() {
		fmt.Fprintf(w, "%s  %s\n", it.Path, sizeText(it.Size))
		return nil
	}
	l, err := backuprepo.List(ctx, s, snap.PC, snap.ID, it.ID, 0)
	if err != nil {
		return err
	}
	if p := l.Path(); p != "" {
		fmt.Fprintln(w, p)
	}
	for _, e := range l.Entries {
		name := e.Name
		switch {
		case e.Kind == "volume":
			name = backuprepo.VolumeName(e) + `\`
		case e.IsContainer():
			name += `\`
		}
		mod := ""
		if e.ModTime != 0 {
			mod = time.Unix(0, e.ModTime).Local().Format("02.01.2006 15:04")
		}
		size := ""
		if !e.IsContainer() {
			size = fmt.Sprintf("%d", e.Size)
		}
		fmt.Fprintf(w, "  %-16s %14s  %s\n", mod, size, name)
	}
	return nil
}

func restore(ctx context.Context, s *repo.Store, rest []string, to string, w io.Writer) error {
	snap, it, err := target(ctx, s, rest)
	if err != nil {
		return err
	}
	if it.ID != 0 && !it.IsContainer() {
		return errors.New("restore nimmt einen Ordner oder ein Volume; für eine Datei ihren Ordner angeben")
	}
	start := time.Now()
	rep, err := backuprepo.Extract(ctx, s, snap.PC, snap.ID, it.ID, to)
	fmt.Fprintf(w, "%d Ordner, %d Dateien, %s nach %s in %s\n", rep.Dirs, rep.Files, sizeText(rep.Bytes), to, time.Since(start).Round(time.Second))
	for _, x := range rep.Renamed {
		fmt.Fprintln(w, "umbenannt:", x)
	}
	for _, x := range rep.Skipped {
		fmt.Fprintln(w, "nicht angelegt:", x)
	}
	return err
}

// sizeText zeigt eine Größe in MB oder GB.
func sizeText(n int64) string {
	if n < 1e9 {
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
	return backuprepo.GB(n)
}
