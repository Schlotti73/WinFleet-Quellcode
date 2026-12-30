// winfleet-server ist der zentrale Server.
//
// Agent-Port 8443 mit mTLS, Webinterface auf 8444 (M4) und Verwaltung über
// die Kommandozeile (Tokens, Agents, Sperren, Aufträge, Einrichtungslinks).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/api"
	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/ca"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/web"
)

// Version wird beim Release per -ldflags gesetzt.
var Version = "0.8.0"

func main() {
	if len(os.Args) < 2 {
		// Doppelklick im Explorer: Menü bzw. Einrichtungsassistent (E31).
		if console.StartedByDoubleClick() {
			if err := menuCmd(nil); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
		usage()
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args, log)
	case "install":
		err = installCmd(args)
	case "uninstall":
		err = uninstallCmd(args)
	case "service":
		err = serviceCmd(args)
	case "fingerprint":
		err = fingerprint(args)
	case "token":
		err = token(args)
	case "agents":
		err = agents(args)
	case "revoke":
		err = revoke(args)
	case "delete":
		err = deleteAgent(args)
	case "send":
		err = send(args)
	case "job":
		err = job(args)
	case "inventory":
		err = inventoryCmd(args)
	case "audit":
		err = auditLog(args)
	case "invite":
		err = invite(args)
	case "setting":
		err = settingCmd(args)
	case "exclude":
		err = excludeCmd(args)
	case "exclusions":
		err = exclusionsCmd(args)
	case "runs":
		err = runsCmd(args)
	case "policy":
		err = policyCmd(args)
	case "defender":
		err = defenderCmd(args)
	case "reinstall-flag":
		err = reinstallCmd(args)
	case "alerts":
		err = alertsCmd(args)
	case "release":
		err = releaseCmd(args)
	case "releases":
		err = releasesCmd(args)
	case "update":
		err = updateCmd(args)
	case "paket":
		err = paketCmd(args)
	case "menu":
		err = menuCmd(args)
	case "user":
		err = userCmd(args)
	case "backup":
		err = backupCmd(args)
	case "backup-passphrase":
		err = backupPassCmd(args)
	case "backup-schedule":
		err = scheduleCmd(args)
	case "notify-mail":
		err = notifyCmd(args)
	case "restore":
		err = restoreCmd(args)
	case "backup-repo":
		err = backupRepoCmd(args)
	case "backup-runs":
		err = backupRunsCmd(args)
	case "backup-marker":
		err = backupMarkerCmd(args)
	case "backup-source":
		err = backupSourceCmd(args)
	case "version":
		fmt.Println(Version)
	default:
		usage()
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Aufruf (alle Befehle kennen -data Ordner, Standard ./data):
  winfleet-server serve [-agent-addr :8443] [-web-addr :8444] [-names name,ip,...]
  winfleet-server install -data <ordner> -names name,ip,... [-agent-addr :8443] [-web-addr :8444]   (Windows-Dienst)
  winfleet-server uninstall
  winfleet-server fingerprint
  winfleet-server token [-ttl 24h] [-note Text]
  winfleet-server agents
  winfleet-server revoke <agent-id> [Grund]
  winfleet-server delete [-yes] <agent-id>   gesperrten PC samt Aufträgen, Läufen und Inventar löschen
  winfleet-server send [-params-file datei] <agent-id> <befehl> [json-parameter]
  winfleet-server job [-result] <auftrags-id>
  winfleet-server inventory [-updates] <agent-id>
  winfleet-server invite [-ttl 24h] [-url https://name:8444]
  winfleet-server setting -scope global|group:<id>|pc:<agent-id> -key <schlüssel> (-value-file datei | -clear)
  winfleet-server exclude -scope ... -kind package|kb -target <ziel> [-allow] [-reason text] [-until 2026-12-31]
  winfleet-server exclude -delete <id>
  winfleet-server exclusions
  winfleet-server runs [-agent <agent-id>] [-n 20]
  winfleet-server policy <agent-id>
  winfleet-server defender <agent-id>
  winfleet-server reinstall-flag [-note text] [<paket-id> on|off]
  winfleet-server alerts
  winfleet-server release import [-skip-verify] <release-ordner>
  winfleet-server release approve|withdraw <version>
  winfleet-server release cleanup [-dry-run]   alte Agent-Versionen löschen (täglich auch von selbst)
  winfleet-server releases
  winfleet-server update <version> <agent-id> [<agent-id> …]
  winfleet-server paket suchen|status|install [<paket.zip>]|zurueck   (Update des Servers)
  winfleet-server menu      (Menü und Einrichtungsassistent, auch per Doppelklick)
  winfleet-server user list | disable <name> [Grund] | enable <name>
  winfleet-server backup -out <datei> [-passphrase-file <pfad>]
  winfleet-server backup-passphrase
  winfleet-server backup-schedule [-dir <ordner>] [-keep 14] [-at 03:00] [-off]
  winfleet-server restore -in <datei> -data <leerer Ordner> [-passphrase-file <pfad>]
  winfleet-server backup-repo init -path <ordner> -sheet <datei.html>
  winfleet-server backup-repo verify-code | print-sheet -sheet <datei.html> | encryption on|off | status
  winfleet-server backup-repo cleanup | deleted | undelete <stand> | check [-structure | -all] [-percent 5]
  winfleet-server backup-repo move -path <ordner>
  winfleet-server backup-repo copy -to <ziel> [-purge-now] [-confirm-delete <anzahl>] [-delay-days 30]
  winfleet-server backup-repo ls <stand> [-path <präfix>] [-sha256]
  winfleet-server backup-repo analyze [<pc> [<pc>]] [-top 20]   was PCs gemeinsam haben und woraus ihr letzter Stand besteht
  winfleet-server backup-repo guardian-key   Schlüssel für Guardian-Zertifikate nachrüsten (fragt den Code)
  winfleet-server backup-repo delete-pc <pc> [-confirm <name>]   Sicherungen eines gesperrten oder gelöschten PCs in die Karenz
  winfleet-server backup-runs -agent <agent-id> [-n 20] [-json] | -report <lauf-id>
  winfleet-server backup-marker list [-agent <agent-id>|*] [-json]
  winfleet-server backup-marker confirm|reject|remove -agent <agent-id> -volume <guid> -path <ordner> -sha256 <hash>
  winfleet-server backup-source show|clear -agent <neuer pc>
  winfleet-server backup-source set -agent <neuer pc> -from <alter pc>   nach dem Neuaufsetzen: Stände des alten PCs lesen
  winfleet-server notify-mail -server <name:port> -from <adresse> -to <adresse,…> [-user <name>] [-security starttls|tls|none] [-link https://…] [-password-file <datei>]
  winfleet-server notify-mail [test | off]
  winfleet-server audit [-n 50]
  winfleet-server version`)
	os.Exit(2)
}

func dataFlag(fs *flag.FlagSet) *string { return fs.String("data", "data", "Datenordner") }

// openStore öffnet die Datenbank eines vorhandenen Servers und legt nie eine
// an: Ohne -data entstünde sonst im aktuellen Ordner still ein zweiter
// Datenordner, und ein Token daraus gälte beim echten Server nicht (VM-Probe
// 0.10.11).
func openStore(data string) (*store.Store, error) {
	if err := checkDataFile(data, dataDB); err != nil {
		return nil, err
	}
	return createStore(data)
}

// loadCA lädt die CA eines vorhandenen Servers. Anlegen darf sie nur der
// Server selbst (runServer).
func loadCA(data string) (*ca.CA, error) {
	if err := checkDataFile(data, dataCA); err != nil {
		return nil, err
	}
	return ca.LoadOrCreate(filepath.Join(data, "ca"))
}

// Woran ein Datenordner zu erkennen ist. winupd.db ist die Datenbank aus der
// Zeit vor der Umbenennung.
var (
	dataCA = []string{filepath.Join("ca", "ca.key")}
	dataDB = []string{"winfleet.db", "winupd.db"}
)

// checkDataDir prüft, ob data der Datenordner eines Servers ist, und ändert
// nichts.
func checkDataDir(data string) error {
	if err := checkDataFile(data, dataCA); err != nil {
		return err
	}
	return checkDataFile(data, dataDB)
}

// checkDataFile verlangt eine der Dateien in data.
func checkDataFile(data string, names []string) error {
	abs, err := filepath.Abs(data)
	if err != nil {
		return err
	}
	for _, n := range names {
		_, err := os.Stat(filepath.Join(abs, n))
		if err == nil {
			return nil
		}
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%s ist nicht lesbar; bitte in einer Konsole als Administrator aufrufen", abs)
		}
	}
	msg := fmt.Sprintf("%s ist kein Datenordner eines WinFleet-Servers (%s fehlt). ", abs, names[0])
	switch svc := serviceDataDir(); {
	case svc == "":
		msg += "Den Ordner des Servers mit -data angeben"
	case strings.EqualFold(filepath.Clean(svc), abs):
		msg += "Der Dienst nutzt diesen Ordner, hat ihn aber noch nicht angelegt; läuft er gerade erst an, kurz warten und wiederholen"
	default:
		msg += fmt.Sprintf("Der Dienst auf diesem Rechner nutzt %s, bitte mit -data angeben", svc)
	}
	return errors.New(msg)
}

// createStore öffnet die Datenbank und legt sie an, wenn es sie nicht gibt.
func createStore(data string) (*store.Store, error) {
	path := filepath.Join(data, "winfleet.db")
	if err := renameLegacyDB(data, path); err != nil {
		return nil, err
	}
	return store.Open(context.Background(), path)
}

// renameLegacyDB übernimmt einmalig die Datenbank aus der Zeit als winupd
// (winupd.db mit -wal und -shm), wenn es winfleet.db noch nicht gibt.
func renameLegacyDB(data, path string) error {
	if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	legacy := filepath.Join(data, "winupd.db")
	if _, err := os.Stat(legacy); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Rename(legacy+suffix, path+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("alte Datenbank übernehmen: %w", err)
		}
	}
	if err := os.Rename(legacy, path); err != nil {
		return fmt.Errorf("alte Datenbank übernehmen: %w", err)
	}
	return nil
}

var cliActor = store.Actor{User: "cli"}

// brokenServerForTest setzt tools/release -broken-server-for-test (nur
// Test-Builds): Der Server erhöht die Version des Schemas, als hätte er
// migriert, und meldet sich nie bereit. So prüft die VM-Probe den
// Rücksprung samt Datenbank (E30).
var brokenServerForTest string

// serveOpts sind die Einstellungen von serve; der Dienst bekommt dieselben.
type serveOpts struct {
	data, addr, webAddr, names string
}

func serveFlags(name string, args []string) serveOpts {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	var o serveOpts
	data := dataFlag(fs)
	fs.StringVar(&o.addr, "agent-addr", ":8443", "Adresse des Agent-Ports")
	fs.StringVar(&o.webAddr, "web-addr", ":8444", "Adresse des Webinterface, leer schaltet es ab")
	host, _ := os.Hostname()
	fs.StringVar(&o.names, "names", host, "Namen und IPs im Serverzertifikat, durch Komma getrennt")
	fs.Parse(args)
	o.data = *data
	return o
}

func serve(args []string, log *slog.Logger) error {
	o := serveFlags("serve", args)
	// Unter Linux und in Docker kommt beim Beenden SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServer(ctx, o, log)
}

// runServer läuft, bis ctx endet oder ein Port nicht mehr bedient werden
// kann.
func runServer(ctx context.Context, o serveOpts, log *slog.Logger) error {
	// Vor allem anderen: CA-Schlüssel, TOTP-Schlüssel und Datenbank liegen hier.
	if err := datadir.Protect(o.data); err != nil {
		return err
	}
	// Repository der Datensicherung: Befunde melden, den Server nicht
	// aufhalten. Die Rechte aller Packs prüft er erst nebenher.
	for _, p := range backuprepo.StartupCheck(o.data) {
		log.Warn("Datensicherung: " + p.String())
	}
	go func() {
		for _, p := range backuprepo.ProtectRepo(o.data) {
			log.Warn("Datensicherung: " + p.String())
		}
	}()
	c, err := ca.LoadOrCreate(filepath.Join(o.data, "ca"))
	if err != nil {
		return err
	}
	st, err := createStore(o.data)
	if err != nil {
		return err
	}
	defer st.Close()
	syncOwnMarkers(ctx, o.data, st, log)
	if brokenServerForTest == "1" && trust.TestBuild() {
		v, err := st.BumpVersionForTest(context.Background())
		log.Error("TEST-BUILD: absichtlich defekt, Schema vorgetäuscht migriert, keine Bereitmeldung", "version", Version, "schema", v, "err", err)
	}
	if n, err := st.BackfillRuns(context.Background()); err != nil {
		return fmt.Errorf("Läufe nachtragen: %w", err)
	} else if n > 0 {
		log.Info("Läufe aus älteren Ergebnissen nachgetragen", "anzahl", n)
	}
	nameList := splitList(o.names)
	chain, key, err := c.ServerCert(nameList, time.Now())
	if err != nil {
		return err
	}
	s := api.New(st, c, log)
	broker := live.New()
	s.Live = broker
	s.Releases = openRepo(o.data)
	// Sicherungsläufe der PCs (S7); das Repository öffnet erst der erste Lauf.
	bk := backuprun.New(o.data, st, log)
	bk.Start(ctx)
	go bk.IndexFiles(ctx)
	s.Backup = bk
	if trust.TestBuild() {
		log.Warn("TEST-BUILD: Dieser Server prüft Releases nur gegen den Testschlüssel")
	}
	servers := []*http.Server{s.HTTPServer(o.addr, s.TLSConfig(chain, key))}
	log.Info("Agent-Port bereit", "version", Version, "addr", o.addr, "namen", strings.Join(nameList, ","), "ca_fingerprint", c.Fingerprint())

	link := ""                     // Adresse des Webinterface für Mails
	wake := make(chan struct{}, 1) // Aufräumen und Prüfung per Knopf
	maint := &backuprepo.Tracker{Changed: broker.PublishAll}
	if o.webAddr != "" {
		link = webURL(nameList[0], o.webAddr)
		// Der TOTP-Schlüssel liegt getrennt von der Datenbank, gehört aber zur
		// Sicherung (winfleet-server backup).
		box, err := auth.LoadOrCreateKey(filepath.Join(o.data, auth.KeyFile))
		if err != nil {
			return err
		}
		ws, err := web.New(st, box, log)
		if err != nil {
			return err
		}
		ws.Agents = s
		ws.Live = broker
		ws.ReleaseLifetime = UpdateLifetime
		ws.Releases = s.Releases
		ws.Version = Version
		ws.Data = o.data
		ws.Background = ctx
		ws.BackupRead, ws.BackupWrite, ws.BackupActive = bk.Read, bk.Write, bk.Active
		ws.Files, ws.FilesMissing = bk.Files, bk.FilesMissing
		ws.Maintenance = maint
		ws.MaintenanceWake = func() {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		ws.Update = web.UpdateHooks{
			SelfSwap: selfSwap,
			Check: func(ctx context.Context) error {
				cfg, err := storeUpdateConfig(ctx, st)
				if err != nil {
					return err
				}
				_, err = newChecker(o.data).Check(ctx, cfg)
				return err
			},
			Install: func(ctx context.Context, a store.Actor, out io.Writer) error {
				return installUpdate(ctx, o.data, st, "", a, out, func(string) bool { return true })
			},
		}
		ws.CAFingerprint = c.Fingerprint()
		ws.AgentURL = webURL(nameList[0], o.addr)
		servers = append(servers, ws.HTTPServer(o.webAddr, web.TLSConfig(chain, key)))
		log.Info("Webinterface bereit", "url", webURL(nameList[0], o.webAddr))
		if err := firstAccountLink(st, nameList[0], o.webAddr, log); err != nil {
			return err
		}
	}

	go purgeLoop(ctx, st, log)
	go maintenanceLoop(ctx, o.data, st, log, link, wake, broker.PublishAll, maint)
	go updateLoop(ctx, o.data, st, log)
	go watchStore(ctx, st, storeWatch, broker.PublishAll)
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func() {
			if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s: %w", srv.Addr, err)
				return
			}
			errc <- nil
		}()
	}
	// Nach einem ruhigen Start: Ergebnis eines Updates ins Audit-Log und
	// Bereitmeldung für den Hilfsprozess (E30).
	ready := time.NewTimer(5 * time.Second)
	defer ready.Stop()
	var runErr error
wait:
	for {
		select {
		case <-ctx.Done():
			break wait
		case runErr = <-errc:
			break wait
		case <-ready.C:
			if brokenServerForTest != "1" || !trust.TestBuild() {
				afterStart(ctx, o.data, st, log, broker.PublishAll)
			}
		}
	}
	// Erst die Sicherung: keine neuen Packs, laufende bekommen 20 Sekunden
	// (I18), solange die Ports noch antworten.
	bk.Close(context.Background())
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		srv.Shutdown(sctx)
	}
	return runErr
}

// webURL baut die Adresse des Webinterface aus Name und Listen-Adresse.
func webURL(name, addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8444"
	}
	if port == "443" {
		return "https://" + name
	}
	return "https://" + net.JoinHostPort(name, port)
}

// firstAccountLink gibt beim Start einen einmaligen Einrichtungslink ins Log,
// solange es kein Konto gibt. Es gibt keine Standardkonten.
func firstAccountLink(st *store.Store, name, webAddr string, log *slog.Logger) error {
	ctx := context.Background()
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	tok, exp, err := st.CreateSetupLink(ctx, store.Actor{User: "start"}, store.DefaultSetupTTL, time.Now())
	if err != nil {
		return err
	}
	log.Warn("Noch kein Konto. Erstes Konto über diesen einmaligen Link einrichten",
		"link", webURL(name, webAddr)+"/setup?t="+tok, "gültig_bis", exp.Local().Format("2006-01-02 15:04"))
	return nil
}

// purgeLoop räumt abgelaufene Sitzungen und Zähler stündlich auf, Läufe und
// erledigte Aufträge nach 90 Tagen einmal täglich (E18). Das Audit-Log
// bleibt.
func purgeLoop(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	var lastRuns time.Time
	for {
		now := time.Now()
		if err := st.PurgeExpired(ctx, now); err != nil && ctx.Err() == nil {
			log.Warn("Aufräumen", "err", err)
		}
		// Aufträge an PCs, die sich nicht melden, verfallen sichtbar (E17).
		if n, err := st.ExpireJobs(ctx, now); err != nil && ctx.Err() == nil {
			log.Warn("Aufträge verfallen lassen", "err", err)
		} else if n > 0 {
			log.Info("Aufträge verfallen", "anzahl", n)
		}
		if now.Sub(lastRuns) >= 24*time.Hour {
			lastRuns = now
			if runs, jobs, err := st.PurgeRuns(ctx, now); err != nil && ctx.Err() == nil {
				log.Warn("Alte Läufe löschen", "err", err)
			} else if runs+jobs > 0 {
				log.Info("Alte Läufe gelöscht", "läufe", runs, "aufträge", jobs, "älter_als", store.RunRetention)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	c, err := loadCA(*data)
	if err != nil {
		return err
	}
	fmt.Println(c.Fingerprint())
	return nil
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	data := dataFlag(fs)
	ttl := fs.Duration("ttl", store.DefaultTokenTTL, "Laufzeit")
	note := fs.String("note", "", "Notiz, etwa der vorgesehene PC")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	tok, exp, err := st.CreateEnrollmentToken(context.Background(), cliActor, *note, *ttl, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(tok)
	fmt.Fprintf(os.Stderr, "einmalig gültig bis %s\n", exp.Local().Format("2006-01-02 15:04"))
	return nil
}

func agents(args []string) error {
	fs := flag.NewFlagSet("agents", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	list, err := st.ListAgents(context.Background())
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tHOSTNAME\tSTATUS\tBUILD\tVERSION\tLETZTER KONTAKT\tIP")
	for _, a := range list {
		seen := "-"
		if !a.LastSeen.IsZero() {
			seen = a.LastSeen.Local().Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", a.ID, a.Hostname, a.Status, a.OS.Build, a.AgentVersion, seen, a.LastIP)
	}
	return w.Flush()
}

func revoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("Agent-ID fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	reason := strings.Join(fs.Args()[1:], " ")
	// Ein laufender Server merkt die Sperre spätestens beim nächsten
	// Prüfintervall einer gehaltenen Anfrage und bei jeder neuen Anfrage.
	if err := st.RevokeAgent(context.Background(), cliActor, fs.Arg(0), reason, time.Now()); err != nil {
		return err
	}
	fmt.Println("gesperrt")
	return nil
}

// deleteAgent löscht einen gesperrten PC (erst revoke).
func deleteAgent(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	data := dataFlag(fs)
	yes := fs.Bool("yes", false, "ohne Rückfrage")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("genau eine Agent-ID nötig")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	a, err := st.GetAgent(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if a.Status != store.StatusRevoked {
		return store.ErrNotRevoked
	}
	if !*yes && !confirm(fmt.Sprintf("PC %s (%s) mit Aufträgen, Läufen, Inventar und eigenen Einstellungen endgültig löschen?", a.Hostname, a.ID)) {
		return errors.New("abgebrochen")
	}
	d, err := st.DeleteAgent(ctx, cliActor, a.ID, time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("gelöscht: %s, %d Aufträge, %d Läufe; das Audit-Log bleibt\n", d.Hostname, d.Jobs, d.Runs)
	return nil
}

func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	data := dataFlag(fs)
	lifetime := fs.Duration("expires", time.Hour, "Ablaufzeit des Auftrags")
	paramsFile := fs.String("params-file", "", "Parameter als JSON aus dieser Datei (statt als drittes Argument; Windows PowerShell 5.1 entfernt Anführungszeichen in Argumenten)")
	fs.Parse(args)
	if fs.NArg() < 2 {
		return errors.New("Agent-ID und Befehl nötig")
	}
	var params any
	switch {
	case *paramsFile != "" && fs.NArg() >= 3:
		return errors.New("Parameter entweder als Argument oder mit -params-file, nicht beides")
	case *paramsFile != "":
		b, err := os.ReadFile(*paramsFile)
		if err != nil {
			return err
		}
		params = json.RawMessage(bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})))
	case fs.NArg() >= 3:
		params = json.RawMessage(fs.Arg(2))
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now()
	c, err := protocol.NewCommand(protocol.NewID(), protocol.Name(fs.Arg(1)), params, now, *lifetime)
	if err != nil {
		return err
	}
	// Wie im Webinterface: backup.* nur für PCs mit aktiver Sicherung (E21).
	if err := api.CheckBackupCommand(context.Background(), st, fs.Arg(0), c); err != nil {
		return err
	}
	if err := st.EnqueueJob(context.Background(), cliActor, fs.Arg(0), c, now); err != nil {
		return err
	}
	fmt.Println(c.ID)
	return nil
}

func job(args []string) error {
	fs := flag.NewFlagSet("job", flag.ExitOnError)
	data := dataFlag(fs)
	withResult := fs.Bool("result", false, "zusätzlich die Ergebnisdaten als JSON ausgeben")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("Auftrags-ID fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	j, err := st.GetJob(context.Background(), fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Printf("%s %s %s status=%s zustellungen=%d fehler=%s %s\n", j.Command.ID, j.Command.Name, j.Command.Params, j.Status, j.Deliveries, j.Error, j.Detail)
	if *withResult && j.Result != "" {
		fmt.Println(j.Result)
	}
	return nil
}

func inventoryCmd(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ExitOnError)
	data := dataFlag(fs)
	onlyUpdates := fs.Bool("updates", false, "nur Pakete mit verfügbarem Update")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("Agent-ID fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	inv, err := st.Inventory(context.Background(), fs.Arg(0))
	if err != nil {
		return err
	}
	if inv.CollectedAt.IsZero() {
		fmt.Println("noch kein Inventar")
		return nil
	}
	fmt.Printf("Stand %s, %d Pakete\n", inv.CollectedAt.Local().Format("2006-01-02 15:04:05"), len(inv.Packages))
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tQUELLE\tTYP\tINSTALLIERT\tVERFÜGBAR\tUPDATE\tNAME")
	for _, p := range inv.Packages {
		if *onlyUpdates && !p.UpdateAvailable {
			continue
		}
		upd := ""
		switch {
		case p.UpdateAvailable && p.NotUpdatable():
			upd = "nicht aktualisierbar"
		case p.UpdateAvailable:
			upd = "ja"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.Source, p.InstallerType, p.InstalledVersion, p.AvailableVersion, upd, p.Name)
	}
	return w.Flush()
}

func invite(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	data := dataFlag(fs)
	ttl := fs.Duration("ttl", store.DefaultSetupTTL, "Laufzeit des Links")
	host, _ := os.Hostname()
	base := fs.String("url", webURL(host, ":8444"), "Adresse des Webinterface")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	tok, exp, err := st.CreateSetupLink(context.Background(), cliActor, *ttl, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(strings.TrimRight(*base, "/") + "/setup?t=" + tok)
	fmt.Fprintf(os.Stderr, "einmalig gültig bis %s, legt ein neues Konto mit vollen Rechten an\n", exp.Local().Format("2006-01-02 15:04"))
	return nil
}

func auditLog(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	data := dataFlag(fs)
	n := fs.Int("n", 50, "Anzahl")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	list, err := st.Audit(context.Background(), *n)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, e := range list {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.At.Local().Format("2006-01-02 15:04:05"), e.Actor, e.IP, e.Action, e.Target, e.Detail)
	}
	return w.Flush()
}
