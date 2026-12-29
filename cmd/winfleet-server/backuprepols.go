package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// repoLsCmd: backup-repo ls <stand> [-path <präfix>] [-sha256] [-id]. Zeigt die
// Einträge eines Stands, mit -sha256 auch den SHA-256 jeder Datei aus ihren
// Chunks; jeder Chunk wird dabei gegen seinen Hash geprüft. Bis zum
// Restore (B5) der Weg, einen Stand auf dem Server nachzusehen.
func repoLsCmd(args []string) error {
	fs := flag.NewFlagSet("backup-repo ls", flag.ExitOnError)
	data := dataFlag(fs)
	prefix := fs.String("path", "", `nur Einträge unter diesem Pfad, etwa C:\Users\anna`)
	withSum := fs.Bool("sha256", false, "SHA-256 des Inhalts jeder Datei ausgeben (liest alle Chunks)")
	withID := fs.Bool("id", false, "Eintrags-ID vor jeder Zeile, etwa für send backup.restore")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("ID des Stands fehlt")
	}
	id, err := backup.ParseID(fs.Arg(0))
	if err != nil {
		return err
	}
	s, _, done, err := openRepoStore(*data)
	if err != nil {
		return err
	}
	defer done()
	ctx := context.Background()
	snap, err := s.Repo.ReadSnapshot(id)
	if err != nil {
		return err
	}
	mr, err := manifest.NewReader(s.Open(ctx, snap.Manifest))
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if *withID {
		fmt.Fprint(w, "ID\t")
	}
	fmt.Fprintln(w, "ART\tGRÖSSE\tSHA256\tPFAD")
	paths := map[uint64]string{}
	want := strings.ToLower(*prefix)
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		p := e.Label
		if e.Kind == manifest.Volume {
			if p == "" {
				p = "{" + e.Name + "}"
			}
		} else {
			p = paths[e.Parent] + `\` + e.Name
		}
		if e.IsContainer() {
			paths[e.ID] = p
		}
		if want != "" && !strings.HasPrefix(strings.ToLower(p), want) {
			continue
		}
		sum := "-"
		if *withSum && e.Kind == manifest.File {
			h := sha256.New()
			if _, err := io.Copy(h, s.Open(ctx, e.Chunks)); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			sum = hex.EncodeToString(h.Sum(nil))
		}
		if *withID {
			fmt.Fprintf(w, "%d\t", e.ID)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", e.Kind, e.Size, sum, p)
	}
	return w.Flush()
}
