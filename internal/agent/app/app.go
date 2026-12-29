// Package app setzt den Agent zusammen: Ablage, Identität, Laufzeitpaket,
// Runner, Warteschlange, Spool und Verbindung. Dienst und Konsolenmodus
// nutzen dasselbe Run.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/arp"
	"github.com/Schlotti73/WinFleet/internal/agent/autoupdate"
	"github.com/Schlotti73/WinFleet/internal/agent/awake"
	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/backupsvc"
	"github.com/Schlotti73/WinFleet/internal/agent/client"
	"github.com/Schlotti73/WinFleet/internal/agent/defender"
	"github.com/Schlotti73/WinFleet/internal/agent/hypervhost"
	"github.com/Schlotti73/WinFleet/internal/agent/inventory"
	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/layout"
	"github.com/Schlotti73/WinFleet/internal/agent/logfile"
	"github.com/Schlotti73/WinFleet/internal/agent/policy"
	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/reboot"
	"github.com/Schlotti73/WinFleet/internal/agent/restoreallow"
	"github.com/Schlotti73/WinFleet/internal/agent/restorejob"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/agent/runtimepin"
	"github.com/Schlotti73/WinFleet/internal/agent/schedule"
	"github.com/Schlotti73/WinFleet/internal/agent/secure"
	"github.com/Schlotti73/WinFleet/internal/agent/selfupdate"
	"github.com/Schlotti73/WinFleet/internal/agent/session"
	"github.com/Schlotti73/WinFleet/internal/agent/spool"
	"github.com/Schlotti73/WinFleet/internal/agent/sysinfo"
	"github.com/Schlotti73/WinFleet/internal/agent/tasks"
	"github.com/Schlotti73/WinFleet/internal/agent/tray"
	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/agent/wu"
	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// App ist der Agent.
type App struct {
	Layout  layout.Layout
	Policy  secure.Policy
	Keys    client.KeyProtector
	Version string
	// RuntimeZip ist das mitgelieferte Laufzeitpaket (aus dem MSI).
	RuntimeZip string
	Log        *slog.Logger
	// EnrollFrom liefert Beitrittsdaten aus dem MSI; nil im Konsolenmodus.
	EnrollFrom EnrollSource
	// Exe ist die Datei des Dienstes, die ein Update tauscht (Standard: die
	// laufende).
	Exe string
	// AutoUpdate hält die automatische Installation von Windows aus (E19),
	// beim Start und vor jedem Teil Windows Update. Nil im
	// Entwicklungsmodus, damit der Agent dort die Registry nicht anfasst.
	AutoUpdate tasks.AutoUpdate
	// BackupUpdateGrace ersetzt die 30 Minuten, die ein Agent-Update auf
	// eine laufende Sicherung wartet (I7); nur Test-Builds setzen sie.
	BackupUpdateGrace time.Duration
	// RemoveLimit ersetzt das Zeitlimit von software.remove (nur
	// Test-Builds); 0 heißt Vorgabe.
	RemoveLimit time.Duration
	// Symbol startet das Symbol im Infobereich (E41), wenn die Policy es
	// verlangt. Nur im Dienst, denn es braucht SYSTEM.
	Symbol bool
}

// EnrollSource sind hinterlegte Beitrittsdaten (MSI, siehe enrollreg).
type EnrollSource interface {
	Load() (server, fingerprint, token string, ok bool, err error)
	Clear() error
}

// DefaultRuntimeZip ist der Ort neben der Agent-Datei, an dem das MSI das
// Laufzeitpaket ablegt.
func DefaultRuntimeZip(version string) string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "runtime", "winfleet-runtime-"+version+".zip")
}

// PrepareStore legt die Ablage mit geschützten Rechten an.
func (a *App) PrepareStore() error {
	if err := a.Policy.EnsureDir(a.Layout.Root); err != nil {
		return fmt.Errorf("Ablage %s schützen: %w", a.Layout.Root, err)
	}
	return a.Policy.Check(a.Layout.Root, true)
}

// Enroll tritt dem Server bei und speichert die Identität geschützt.
func (a *App) Enroll(ctx context.Context, server, fingerprint, token string) (*client.Identity, error) {
	if err := a.PrepareStore(); err != nil {
		return nil, err
	}
	if _, err := client.LoadIdentityWith(a.Layout.Identity(), a.Keys); err == nil {
		return nil, fmt.Errorf("dieser PC ist schon beigetreten (%s); für einen neuen Beitritt den Ordner leeren", a.Layout.Identity())
	}
	host, err := sysinfo.Hostname()
	if err != nil {
		return nil, err
	}
	osInfo, err := sysinfo.OS()
	if err != nil {
		return nil, err
	}
	id, err := client.Enroll(ctx, client.EnrollParams{ServerURL: server, CAFingerprint: fingerprint, Token: token,
		Hostname: host, OS: osInfo, Version: a.Version})
	if err != nil {
		return nil, err
	}
	return id, id.SaveWith(a.Layout.Identity(), a.Keys)
}

// Run läuft, bis ctx endet. Fehlt das Laufzeitpaket oder ist es beschädigt,
// bleibt der Agent trotzdem verbunden; Aufträge scheitern dann mit
// integrity, damit der Admin es im Webinterface sieht.
func (a *App) Run(ctx context.Context) error {
	log := a.Log
	if err := a.PrepareStore(); err != nil {
		return err
	}
	if trust.TestBuild() {
		log.Warn("TEST-BUILD: Dieser Agent vertraut nur dem Testschlüssel und gehört nie auf echte PCs")
	}
	// Gleich beim Start, nicht erst im ersten Fenster: Sonst installiert
	// Windows bis dahin selbst (E19).
	var autoUpd *autoupdate.Reporter
	if a.AutoUpdate != nil {
		autoUpd = &autoupdate.Reporter{Inner: a.AutoUpdate, Path: filepath.Join(a.Layout.State(), "autoupdate.json"), Log: log}
		if changed, err := autoUpd.Ensure(); err != nil {
			log.Warn("Automatische Installation von Windows nicht abgeschaltet", "err", err)
		} else if changed {
			log.Info("Automatische Installation von Windows abgeschaltet, WinFleet installiert die Updates (E19)")
		}
	}
	id, err := a.identity(ctx)
	if err != nil {
		return err
	}

	r, rtVersion := a.prepareRunner()
	var scripts winget.Scripter = brokenRuntime{}
	if r != nil {
		a.selfTest(ctx, r)
		scripts = r
	}
	dispatch := tasks.New()
	invStore, err := inventory.Open(filepath.Join(a.Layout.State(), "inventory.json"), log)
	if err != nil {
		return err
	}
	polStore, err := policy.Open(filepath.Join(a.Layout.State(), "policy.json"), log)
	if err != nil {
		return err
	}
	// Sicherungs-Policy (I5): ohne sie sichert der Agent nichts (E21).
	bkStore, err := policy.OpenBackup(filepath.Join(a.Layout.State(), "backup-policy.json"), log)
	if err != nil {
		return err
	}
	engine := winget.New(scripts, log)
	// Ausnahmen (E16) aus der lokalen Policy, auch ohne Server.
	engine.Excluded = func(id string) (bool, string) {
		ok, e := polStore.Current().Excluded(protocol.ExclusionPackage, id, time.Now())
		return ok, e.Describe()
	}
	// Uninstall-Install automatisch nur für freigegebene Pakete (E13), mit
	// gespeichertem Stand vor jedem Schritt.
	engine.ReinstallAllowed = func(id string) bool { return polStore.Current().ReinstallAllowed(id) }
	journal := &winget.Journal{Path: filepath.Join(a.Layout.State(), "reinstall.json")}
	engine.Journal = journal
	// Größe und Entfernbarkeit aus der Registry (E39, E40).
	guard := arp.SystemGuard()
	soft := &arp.Software{Reg: arp.WinRegistry{}, Path: filepath.Join(a.Layout.State(), "sizes.json"),
		Own: arp.OwnProduct, Safe: guard.Safe, Folder: arp.Folder, Size: arp.FolderSize, Background: backupsvc.Background, Log: log, RemoveLimit: a.RemoveLimit,
		Start: func(c arp.Command) (arp.Process, error) {
			if r == nil {
				return nil, fmt.Errorf("%w: Laufzeitpaket oder Skripte nicht bereit", runner.ErrIntegrity)
			}
			p, err := r.StartProgram(c.Exe, c.Args)
			if err != nil {
				return nil, err
			}
			return p, nil
		}}
	engine.Software = soft
	wgTasks := tasks.NewWinget(engine, invStore, log)
	wgTasks.Remover = soft
	wgTasks.WU = wu.New(scripts, log)
	if wgTasks.Updates, err = wu.OpenStatus(filepath.Join(a.Layout.State(), "updates.json"), log); err != nil {
		return err
	}
	if autoUpd != nil { // sonst stünde ein leerer Zeiger in der Schnittstelle
		wgTasks.AutoUpdate = autoUpd
	}
	wgTasks.System = system{}
	wgTasks.SettleAfterBoot = 2 * time.Minute
	wgTasks.Awake = awake.Hold
	wgTasks.Register(dispatch)
	// Defender (E20): stündlich prüfen, veraltete Definitionen aktualisieren,
	// defender.update per Klick; der Stand geht mit dem Heartbeat.
	def := defender.New(scripts, filepath.Join(a.Layout.State(), "defender.json"), log)
	def.Interval = func() time.Duration { return time.Duration(polStore.Current().DefenderHours) * time.Hour }
	tasks.RegisterDefender(dispatch, def)

	sp, err := spool.Open(a.Layout.Spool(), spool.DefaultMaxFiles, spool.DefaultMaxBytes, log)
	if err != nil {
		return err
	}
	c, err := client.New(id)
	if err != nil {
		return err
	}
	defer c.Close()
	upd, err := a.updater(c)
	if err != nil {
		return err
	}
	bk, closeBackupLog, err := a.backupService(id, c, bkStore, upd, r)
	if err != nil {
		return err
	}
	defer closeBackupLog()
	tasks.RegisterBackup(dispatch, bk)
	// backup.restore (S8): eigener geschützter Ordner im Systemlaufwerk, an
	// den alten Ort nur mit dem Vermerk aus restore-allow.
	tasks.RegisterRestore(dispatch, &restorejob.Runner{
		Source: c, Root: string(backupjob.SystemDrive()) + `:\` + restorejob.FolderName,
		ClaimRoot: a.Policy.ClaimDir, Free: restorejob.DiskFree, Log: log,
		Reserve: restorejob.DefaultReserve, GiveUp: restorejob.DefaultGiveUp, Wait: restorejob.Sleep,
		Home: &restorejob.Home{
			Allowed:  func() (map[string]string, bool, error) { return restoreallow.Users(a.Layout.State(), time.Now()) },
			Volume:   restorejob.FixedVolume,
			System:   string(backupjob.SystemDrive()) + ":",
			Profiles: backupjob.ProfileFolders,
			Stamp:    restorejob.Stamp,
		},
	}, bk.Enabled, awake.Hold, log)
	tasks.RegisterUpdate(dispatch, upd, bk.PauseForUpdate)
	// Status für das Symbol im Infobereich (E41). Er liest nur mit.
	status := &tray.Collector{Path: filepath.Join(a.Layout.State(), "tray.json"), Version: a.Version, LogPath: a.Layout.Log(), Log: log,
		Updating: upd.Busy, RebootPending: reboot.Pending, Policy: polStore.Current, Inventory: invStore.Current,
		Updates: wgTasks.Updates.Current, Defender: def.Current, Backup: func() tray.Backup { return trayBackup(bk.Overview()) }}
	status.Open()
	q, err := jobs.Open(filepath.Join(a.Layout.State(), "jobs.json"), status.Watch(dispatch), sp, log, nil,
		jobs.WithInterruption(upd.InterruptHook), jobs.WithInterrupted(wgTasks.Interrupted(journal)))
	if err != nil {
		return err
	}
	// Während eines Agent-Updates startet kein Auftrag (nie während eines
	// Laufs tauschen, und in der Probezeit nichts anfangen, was ein
	// Rücksprung abbräche).
	q.Hold = upd.Busy
	q.Direct = tasks.BackupCancel(bk)
	if st, err := journal.Load(); err != nil || st != nil {
		// Ein Stand ohne unterbrochenen Auftrag: Der Auftrag war schon
		// gemeldet. Inventar bald erheben, damit der Server den Zustand sieht.
		log.Warn("Stand von Uninstall-Install ohne offenen Auftrag gefunden", "stand", st, "err", err)
		if err := journal.Clear(); err != nil {
			log.Warn("Stand von Uninstall-Install nicht gelöscht", "err", err)
		}
		wgTasks.InventorySoon()
	}
	q.Idle = func(ctx context.Context) {
		wgTasks.DailyInventory(ctx)
		wgTasks.DailyUpdates(ctx)
		def.Periodic(ctx)
	}
	wgTasks.Policy = polStore.Current

	// Zeitplan (E11, E12): geplante Läufe laufen über dieselbe Warteschlange.
	sched := &schedule.Scheduler{
		Path:   filepath.Join(a.Layout.State(), "schedule.json"),
		Policy: polStore.Current,
		Users:  session.Count,
		Log:    log,
		Enqueue: func(parts []protocol.Part, info protocol.ScheduleInfo) error {
			if q.Has(protocol.CmdRunNow) {
				log.Info("Geplanter Lauf entfällt, ein Lauf wartet schon oder läuft")
				return nil
			}
			now := time.Now()
			c, err := protocol.NewCommand(protocol.NewID(), protocol.CmdRunNow, protocol.RunNowParams{Parts: parts}, now, 24*time.Hour)
			if err != nil {
				return err
			}
			return q.EnqueueLocal(c, jobs.Meta{Trigger: protocol.TriggerSchedule, Schedule: &info})
		},
	}
	if err := sched.Open(); err != nil {
		return err
	}
	status.Busy = q.Busy
	status.NextWindow = func() time.Time { _, next := sched.Status(); return next }
	host, err := sysinfo.Hostname()
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)
	defer func() { cancel(); wg.Wait() }()

	// Fortschritt für die Live-Anzeige: gepuffert und ohne Wiederholung. Ist
	// der Puffer voll oder der Server weg, gehen Meldungen verloren; das
	// Ergebnis selbst läuft über den Spool.
	progress := make(chan protocol.Progress, 200)
	wgTasks.Progress = func(p protocol.Progress) {
		status.Progress(p)
		select {
		case progress <- p:
		default:
		}
	}
	wg.Add(8)
	go func() { defer wg.Done(); upd.Run(ctx, sp, q.Wake) }()
	go func() { defer wg.Done(); bk.Run(ctx) }()
	go func() { defer wg.Done(); sched.Run(ctx) }()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-progress:
				if err := c.Progress(ctx, p); err != nil && ctx.Err() == nil {
					log.Debug("Fortschritt nicht gemeldet", "err", err)
				}
			}
		}
	}()
	go func() { defer wg.Done(); q.Run(ctx) }()
	go func() {
		defer wg.Done()
		sp.Run(ctx, c.Result, permanentResultError, 30*time.Second)
	}()
	go func() {
		defer wg.Done()
		invStore.Run(ctx, c.Inventory, permanentInventoryError, time.Minute)
	}()
	go func() {
		defer wg.Done()
		wgTasks.Updates.Run(ctx, c.UpdateStatus, permanentInventoryError, 5*time.Minute)
	}()
	if autoUpd != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			autoUpd.Run(ctx, c.AutoUpdate, protocol.AutoUpdateCheckEvery, 5*time.Minute)
		}()
	}

	if a.Symbol {
		exe, err := a.exe()
		if err != nil {
			return err
		}
		sym := tray.NewManager(exe, session.IDs, func() bool { return polStore.Current().Tray != protocol.TrayOff }, status.Status, log)
		wg.Add(1)
		go func() { defer wg.Done(); sym.Run(ctx) }()
	}

	loop := &client.Loop{
		Client: c,
		Inbox:  q,
		Log:    log,
		State: func() protocol.Heartbeat {
			osInfo, _ := sysinfo.OS()
			users, err := session.Count()
			if err != nil {
				log.Warn("Angemeldete Nutzer nicht ermittelbar", "err", err)
			}
			deferrals, next := sched.Status()
			pending, err := reboot.Pending()
			if err != nil {
				log.Warn("Neustartstatus nicht lesbar", "err", err)
			}
			return protocol.Heartbeat{Hostname: host, OS: osInfo, Version: a.Version, RuntimeVersion: rtVersion, Busy: q.Busy(), RebootPending: pending,
				PolicyVersion: polStore.Version(), LoggedOnUsers: users, Deferrals: deferrals, NextWindow: next.UTC(), Defender: def.Current()}
		},
		SaveIdentity: func(n *client.Identity) error { return n.SaveWith(a.Layout.Identity(), a.Keys) },
		Policy:       polStore,
		Backup:       bkStore,
		OnContact:    upd.Contact,
		OnStep:       status.Contact,
		// Vermerk für Restore im Modus original fürs Audit-Log melden; ein
		// älterer Server kennt den Pfad nicht, dann beim nächsten Mal.
		AfterHeartbeat: func(ctx context.Context) {
			if err := restoreallow.Report(ctx, a.Layout.State(), c.RestoreAllow); err != nil && ctx.Err() == nil {
				log.Debug("Vermerk für Restore nicht gemeldet", "err", err)
			}
		},
	}
	log.Info("Agent läuft", "version", a.Version, "agent", id.AgentID, "server", id.ServerURL, "laufzeit", rtVersion)
	err = loop.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// prepareRunner entpackt Laufzeitpaket und Skripte. Scheitert das, liefert es
// einen Runner, dessen Läufe mit integrity scheitern.
func (a *App) prepareRunner() (*runner.Runner, string) {
	pin, err := runtimepin.Pin()
	if err != nil {
		a.Log.Error("Pin des Laufzeitpakets ungültig", "err", err)
		return nil, ""
	}
	zip := a.RuntimeZip
	if _, err := os.Stat(zip); err != nil {
		// Nach einem Update liegt das Paket nicht neben der Agent-Datei,
		// sondern dort, wohin der Updater es geladen hat.
		if alt := filepath.Join(a.Layout.RuntimeZips(), release.RuntimeFile(pin.Version)); fileExists(alt) {
			zip = alt
		}
	}
	rt, err := runner.InstallRuntime(a.Layout.RuntimeBase(), zip, pin, a.Policy)
	if err != nil {
		a.Log.Error("Laufzeitpaket nicht bereit, Aufträge werden scheitern", "zip", zip, "err", err)
		return nil, ""
	}
	// Ältere Laufzeitpakete bleiben für den Rücksprung liegen; aufgeräumt wird
	// erst nach bestätigtem Update (selfupdate).
	scripts, err := runner.PrepareScripts(ps.FS, a.Layout.ScriptsBase(), a.Policy)
	if err != nil {
		a.Log.Error("Skripte nicht bereit", "err", err)
		return nil, pin.Version
	}
	if err := os.MkdirAll(a.Layout.Temp(), 0o700); err != nil {
		a.Log.Error("Temp-Ordner", "err", err)
	}
	return &runner.Runner{
		Runtime: rt, Scripts: scripts, Checker: a.Policy, Log: a.Log, TempDir: a.Layout.Temp(),
		Protected: []string{a.Layout.Root},
	}, pin.Version
}

// selfTest prüft beim Start, dass der Worker läuft und das Modul mit
// gültiger Signatur lädt. Das Ergebnis steht im Log; ein Fehler hält den
// Agent nicht an, die Aufträge melden ihn dann selbst.
func (a *App) selfTest(ctx context.Context, r *runner.Runner) {
	res, err := r.Run(ctx, ps.SelfTest, map[string]bool{"load_module": true}, 2*time.Minute)
	if err != nil {
		a.Log.Error("Selbsttest des Workers gescheitert", "err", err, "stderr", res.Stderr)
		return
	}
	a.Log.Info("Selbsttest des Workers bestanden", "dauer", res.Duration.Round(time.Millisecond), "ergebnis", string(res.Data))
}

// brokenRuntime steht für den Runner, wenn Laufzeitpaket oder Skripte nicht
// bereit sind. Jeder Auftrag scheitert dann sichtbar mit integrity.
type brokenRuntime struct{}

func (brokenRuntime) Run(context.Context, string, any, time.Duration) (runner.Result, error) {
	return runner.Result{}, fmt.Errorf("%w: Laufzeitpaket oder Skripte nicht bereit, siehe Agent-Log", runner.ErrIntegrity)
}

// permanentInventoryError: Der Server lehnt das Inventar oder den Stand der
// Windows-Update-Suche als ungültig ab.
func permanentInventoryError(err error) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && (ae.Status == 400 || ae.Status == 413)
}

// permanentResultError: Der Server kennt den Auftrag nicht (mehr) oder lehnt
// das Ergebnis als ungültig ab. Erneutes Senden hilft nicht.
func permanentResultError(err error) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && (ae.Status == 400 || ae.Status == 404)
}

// system verbindet die Neustart-Entscheidung mit Windows.
type system struct{}

func (system) RebootPending() (bool, error)             { return reboot.Pending() }
func (system) BootTime() time.Time                      { return reboot.BootTime() }
func (system) Users() (int, error)                      { return session.Count() }
func (system) Shutdown(delay int, comment string) error { return reboot.Shutdown(delay, comment) }

// identity lädt die Identität. Fehlt sie und hat das MSI Beitrittsdaten
// hinterlegt, tritt der Agent damit bei, bis es gelingt oder ctx endet.
func (a *App) identity(ctx context.Context) (*client.Identity, error) {
	id, err := client.LoadIdentityWith(a.Layout.Identity(), a.Keys)
	if err == nil {
		if a.EnrollFrom != nil {
			if _, _, _, ok, _ := a.EnrollFrom.Load(); ok {
				a.Log.Info("Beitrittsdaten aus dem Setup gelöscht, der PC ist schon beigetreten")
				if err := a.EnrollFrom.Clear(); err != nil {
					a.Log.Warn("Beitrittsdaten nicht gelöscht", "err", err)
				}
			}
		}
		return id, nil
	}
	if a.EnrollFrom == nil {
		return nil, fmt.Errorf("Identität laden (erst beitreten): %w", err)
	}
	wait := time.Minute
	for {
		server, fp, token, ok, lerr := a.EnrollFrom.Load()
		switch {
		case lerr != nil:
			a.Log.Error("Beitrittsdaten aus dem Setup unlesbar", "err", lerr)
		case !ok:
			return nil, fmt.Errorf("Identität laden (erst beitreten): %w", err)
		default:
			id, eerr := a.Enroll(ctx, server, fp, token)
			if eerr == nil {
				a.Log.Info("Beigetreten mit den Daten aus dem Setup", "agent", id.AgentID, "server", id.ServerURL)
				if err := a.EnrollFrom.Clear(); err != nil {
					a.Log.Warn("Beitrittsdaten nicht gelöscht", "err", err)
				}
				return id, nil
			}
			// Das Token selbst steht nie im Log.
			a.Log.Error("Beitritt gescheitert, neuer Versuch folgt", "server", server, "err", eerr, "erneut_in", wait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, 15*time.Minute)
	}
}

// backupService baut die Sicherung im Dienst (B2). Sie hat ein eigenes Log
// (log\backup.log); Beginn und Ende stehen auch im Log des Agents.
func (a *App) backupService(id *client.Identity, c *client.Client, bkStore *policy.BackupStore, upd *selfupdate.Updater, r *runner.Runner) (*backupsvc.Service, func(), error) {
	pc, err := backup.ParseID(id.AgentID)
	if err != nil {
		return nil, nil, fmt.Errorf("Agent-ID als PC der Sicherung: %w", err)
	}
	blog, closeLog := a.Log, func() {}
	if w, err := logfile.Open(filepath.Join(filepath.Dir(a.Layout.Log()), "backup.log"), logfile.DefaultLimit); err != nil {
		a.Log.Warn("Log der Sicherung nicht geöffnet, schreibe ins Agent-Log", "err", err)
	} else {
		blog, closeLog = slog.New(slog.NewTextHandler(w, nil)), func() { w.Close() }
	}
	// Lesen ohne Rücksicht auf ACLs, wie es Sicherungsprogramme dürfen.
	if err := backupjob.EnableBackupPrivilege(); err != nil {
		a.Log.Warn("Sicherungsrecht nicht aktiviert", "err", err)
	}
	if err := backupjob.ExposePlaceholders(); err != nil {
		a.Log.Warn("Cloud-Platzhalter nicht sichtbar", "err", err)
	}
	exe, err := a.exe()
	if err != nil {
		closeLog()
		return nil, nil, err
	}
	s := &backupsvc.Service{
		Client: c, PC: pc, Policy: bkStore.Current, Exe: exe, OpenDefender: openDefender(r),
		State:       filepath.Join(a.Layout.State(), "backup"),
		AgentDir:    a.Layout.Root,
		FS:          backupjob.WinFS{},
		ListVolumes: vss.List, Snapshot: vss.Create,
		ReadMS: backupjob.ReadMS, ReadProfiles: backupjob.ReadProfiles, SystemDrive: backupjob.SystemDrive(),
		OnBattery: backupsvc.OnBattery, Metered: backupsvc.Metered, Awake: awake.Hold, Background: backupsvc.Background,
		HyperVHost: backupsvc.HyperVHost,
		OpenHyperV: func() (backupsvc.HyperV, error) {
			if r == nil {
				return nil, runner.ErrIntegrity
			}
			x, err := r.TryReserve()
			if err != nil {
				return nil, err
			}
			return hypervhost.Session{Scripter: x, Done: x.Release}, nil
		},
		Hold: upd.Busy, Log: blog, Main: a.Log, UpdateGrace: a.BackupUpdateGrace,
	}
	if err := s.Open(); err != nil {
		closeLog()
		return nil, nil, err
	}
	return s, closeLog, nil
}

// exe ist der Pfad der Agent-Datei.
func (a *App) exe() (string, error) {
	if a.Exe != "" {
		return a.Exe, nil
	}
	return os.Executable()
}

// trayBackup übersetzt den Stand der Sicherung für das Symbol.
func trayBackup(o backupsvc.Overview) tray.Backup {
	return tray.Backup{Enabled: o.Enabled, Running: o.Running, Stopping: o.Stopping, Progress: o.Progress, Goal: o.Goal,
		LastDone: o.LastDone, Last: o.Last, LastStatus: o.LastStatus, Next: o.Next}
}

// openDefender liefert den Zugang zur Defender-Ausnahme des Agents (E37).
func openDefender(r *runner.Runner) func() (backupsvc.Defender, error) {
	return func() (backupsvc.Defender, error) {
		if r == nil {
			return nil, runner.ErrIntegrity
		}
		x, err := r.TryReserve()
		if err != nil {
			return nil, err
		}
		return defender.Exclusions{Scripter: x, Done: x.Release}, nil
	}
}

// ClearDefenderExclusion entfernt beim Deinstallieren eine Ausnahme bei
// Defender, die ein abgebrochener Lauf übrig ließ.
func (a *App) ClearDefenderExclusion(ctx context.Context) error {
	exe, err := a.exe()
	if err != nil {
		return err
	}
	return backupsvc.ClearExclusion(ctx, filepath.Join(a.Layout.State(), "backup"), exe, a.Log, func() (backupsvc.Defender, error) {
		r, _ := a.prepareRunner()
		return openDefender(r)()
	})
}

// updater baut den Updater für agent.update.
func (a *App) updater(c *client.Client) (*selfupdate.Updater, error) {
	pin, err := runtimepin.Pin()
	if err != nil {
		return nil, err
	}
	exe, err := a.exe()
	if err != nil {
		return nil, err
	}
	key, kerr := trust.ReleaseKey()
	if kerr != nil {
		a.Log.Warn("Agent-Updates abgeschaltet", "err", kerr)
	}
	reserve, rerr := trust.ReserveKey()
	if rerr != nil {
		a.Log.Info("Schlüsselwechsel abgeschaltet", "err", rerr)
	}
	return &selfupdate.Updater{
		Files:       selfupdate.NewFiles(a.Layout.State(), a.Layout.Update(), a.Layout.RuntimeZips()),
		RuntimeBase: a.Layout.RuntimeBase(),
		Version:     a.Version,
		Pin:         pin,
		Exe:         exe,
		Key:         key,
		KeyErr:      kerr,
		Reserve:     reserve,
		Fetch:       c,
		Dirs:        a.Policy,
		Platform:    selfupdate.Windows{TempDir: a.Layout.Temp()},
		Log:         a.Log,
	}, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
