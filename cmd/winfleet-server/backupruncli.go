package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// backupRunsCmd zeigt die Sicherungsläufe eines PCs, mit -report den
// Bericht eines Laufs als JSON. Bis zum Webinterface (B4) der Weg, Läufe
// und Berichte anzusehen.
func backupRunsCmd(args []string) error {
	fs := flag.NewFlagSet("backup-runs", flag.ExitOnError)
	data := dataFlag(fs)
	agent := fs.String("agent", "", "Agent-ID (Pflicht ohne -report)")
	n := fs.Int("n", 20, "Anzahl")
	asJSON := fs.Bool("json", false, "als JSON ausgeben")
	report := fs.String("report", "", "Bericht dieses Laufs als JSON ausgeben")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if *report != "" {
		b, err := st.BackupRunReport(ctx, *report)
		if err != nil {
			return err
		}
		if len(b) == 0 {
			fmt.Println("null")
			return nil
		}
		var out bytes.Buffer
		if err := json.Indent(&out, b, "", "  "); err != nil {
			return err
		}
		fmt.Println(out.String())
		return nil
	}
	if *agent == "" {
		return errors.New("-agent fehlt")
	}
	runs, err := st.BackupRuns(ctx, *agent, *n)
	if err != nil {
		return err
	}
	if *asJSON {
		b, err := json.MarshalIndent(runs, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tBEGINN\tAUSLÖSER\tSTATUS\tGRUND\tHOCHGELADEN\tNEU\tDATEIEN\tGRÖSSE")
	for _, r := range runs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n", r.ID, r.StartedAt.Local().Format("2006-01-02 15:04:05"), r.Trigger,
			r.Status, dash(r.Reason), r.Uploaded, r.Stored, r.Files, r.Size)
	}
	return w.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// backupMarkerCmd zeigt, bestätigt, lehnt ab und entfernt
// Markierungsdateien (I13), wie der Bereich Sicherung im PC-Detail.
func backupMarkerCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("list, confirm, reject oder remove")
	}
	sub := args[0]
	fs := flag.NewFlagSet("backup-marker "+sub, flag.ExitOnError)
	data := dataFlag(fs)
	agent := fs.String("agent", "", "Agent-ID; bei list auch * für alle, leer für die des Servers")
	volume := fs.String("volume", "", "Volume-GUID")
	path := fs.String("path", "", `Ordner ab der Wurzel des Volumes, etwa \Users\anna\Spiele`)
	sha := fs.String("sha256", "", "SHA-256 der Markierungsdatei")
	asJSON := fs.Bool("json", false, "als JSON ausgeben (list)")
	fs.Parse(args[1:])
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch sub {
	case "list":
		list, err := st.BackupMarkers(ctx, *agent)
		if err != nil {
			return err
		}
		if *asJSON {
			b, err := json.MarshalIndent(list, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PC\tZUSTAND\tVOLUME\tPFAD\tSHA256\tDATEIEN\tBYTES\tINHALT")
		for _, m := range list {
			pc := m.AgentID
			if pc == "" {
				pc = "(Server)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%q\n", pc, m.State, m.Marker.Volume, m.Marker.Path, m.Marker.SHA256, m.Files, m.Bytes, clip(m.Content, 60))
		}
		return w.Flush()
	case "confirm", "reject", "remove":
		if *agent == "" || *agent == "*" {
			return errors.New("-agent fehlt")
		}
		m := protocol.Marker{Volume: *volume, Path: *path, SHA256: *sha}
		if err := m.Validate(); err != nil {
			return err
		}
		switch sub {
		case "confirm":
			err = st.ConfirmBackupMarker(ctx, cliActor, *agent, m, time.Now())
		case "reject":
			err = st.RejectBackupMarker(ctx, cliActor, *agent, m, time.Now())
		default:
			err = st.RemoveBackupMarker(ctx, cliActor, *agent, m, time.Now())
		}
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("keine solche Markierung; list zeigt die gemeldeten")
		}
		if errors.Is(err, store.ErrTooManyMarkers) {
			return fmt.Errorf("mehr als %d bestätigte Markierungen gehen nicht; ein Ausschluss für mehrere Ordner geht im Webinterface unter Einstellungen → Sicherungsvorgaben", protocol.MaxBackupMarkers)
		}
		if err != nil {
			return err
		}
		fmt.Println("ok; der PC bekommt die neue Sicherungs-Policy mit dem nächsten Kontakt")
		return nil
	}
	return fmt.Errorf("unbekannt: %s", sub)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// guardianWarned: Der fehlende Schlüssel steht nur einmal je Start im Log.
var guardianWarned atomic.Bool

// syncOwnMarkers trägt die Markierungen des Servers und die Volumes von
// Repository und Kopien in die Datenbank ein (I13), beim Start und bei
// jedem Blick der Wartung.
func syncOwnMarkers(ctx context.Context, data string, st *store.Store, log *slog.Logger) {
	var wfbak string
	if sched, err := backuprepo.LoadSchedule(data); err == nil {
		wfbak = sched.WfbakDir
	}
	own, vols, problems := backuprepo.OwnMarkers(data, wfbak)
	for _, p := range problems {
		log.Warn("Datensicherung: " + p.String())
	}
	ms := make([]store.ServerBackupMarker, 0, len(own))
	for _, m := range own {
		ms = append(ms, store.ServerBackupMarker{Marker: m.Marker, Content: m.Content})
	}
	gk, err := backuprepo.GuardianKey(data)
	switch {
	case errors.Is(err, repo.ErrNoGuardianKey):
		if !guardianWarned.Swap(true) {
			log.Warn("Datensicherung: Repository ohne Schlüssel für die Guardian-Zertifikate (I24); VMs mit vTPM lassen sich auf einem anderen Host nicht starten. Nachrüsten mit backup-repo guardian-key")
		}
	case err != nil && !errors.Is(err, backuprepo.ErrNotConfigured):
		log.Warn("Datensicherung: Schlüssel für die Guardian-Zertifikate", "err", err)
	}
	changed, err := st.SetServerBackup(ctx, ms, vols, gk, time.Now())
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("Datensicherung: eigene Markierungen eintragen", "err", err)
		}
		return
	}
	if changed {
		log.Info("Datensicherung: eigene Markierungen und Volumes eingetragen", "markierungen", len(ms), "volumes", len(vols))
	}
}
