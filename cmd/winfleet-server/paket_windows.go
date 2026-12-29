package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// selfSwap: Unter Windows tauscht sich der Dienst selbst (E30).
const selfSwap = true

func confirm(q string) bool {
	fmt.Print(q + " (ja/nein): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "ja" || line == "j"
}

// serviceBinary liefert die Programmdatei des Dienstes.
func serviceBinary() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return "", fmt.Errorf("Dienst %s nicht gefunden: %w", serviceName, err)
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(c.BinaryPathName)
	if strings.HasPrefix(p, `"`) {
		if i := strings.Index(p[1:], `"`); i >= 0 {
			return p[1 : i+1], nil
		}
	}
	if i := strings.Index(strings.ToLower(p), ".exe"); i >= 0 {
		return p[:i+4], nil
	}
	return p, nil
}

// foreignBinary meldet, ob dieses Programm nicht die Datei des Dienstes
// ist, etwa ein älteres aus dem entpackten Setup-Ordner. Ohne Dienst gibt es
// nichts zu vergleichen.
func foreignBinary() (svc string, foreign bool) {
	svc, err := serviceBinary()
	if err != nil {
		return "", false
	}
	self, err := os.Executable()
	if err != nil {
		return svc, false
	}
	return svc, !sameBinary(svc, self)
}

// sameBinary vergleicht zwei Programmdateien: dieselbe Datei, auch bei
// anderer Schreibweise des Pfads.
func sameBinary(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(fa, fb)
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// startSwap legt den Hilfsprozess an und startet ihn: eine Kopie der
// laufenden, alten Programmdatei. Er überlebt das Beenden des Dienstes.
// Aus dem Dienst heraus kehrt startSwap sofort zurück; der Dienst wird dann
// vom Hilfsprozess beendet.
func startSwap(data, newExe, to, actor string, out io.Writer) error {
	exe, err := serviceBinary()
	if err != nil {
		return err
	}
	cur, err := os.Executable()
	if err != nil {
		return err
	}
	helperDir := filepath.Join(update.Dir(data), "helper")
	os.RemoveAll(helperDir)
	if err := os.MkdirAll(helperDir, 0o700); err != nil {
		return err
	}
	helper := filepath.Join(helperDir, "winfleet-server.exe")
	if err := update.CopyFile(cur, helper); err != nil {
		return err
	}
	s := update.Swap{From: Version, To: to, Actor: actor, Phase: update.PhaseRunning, Started: time.Now().UTC()}
	if err := update.SaveSwap(data, s); err != nil {
		return err
	}
	cmd := exec.Command(helper, "paket", "tausch", "-data", data, "-exe", exe, "-new", newExe, "-to", to)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		cmd.SysProcAttr.CreationFlags &^= windows.CREATE_BREAKAWAY_FROM_JOB
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("Hilfsprozess starten: %w", err)
		}
	}
	cmd.Process.Release()
	fmt.Fprintf(out, "Der Server wird jetzt getauscht (%s → %s). Der Dienst startet in etwa einer Minute neu.\n"+
		"Antwortet der neue Server nicht binnen %v, kommt die alte Version samt Datenbank zurück.\nProtokoll: %s\n",
		Version, to, update.ReadyTimeout, filepath.Join(data, "log", "update.log"))
	return nil
}

// afterUpdate läuft einmal im neuen Dienst nach einem gelungenen Tausch und
// legt „WinFleet-Verwaltung“ im Startmenü an, falls der Eintrag fehlt: Von
// Hand eingerichtete Server haben ihn nie bekommen. Nicht im Hilfsprozess,
// denn der ist die alte Version. Nur nach einem Update, nicht bei jedem
// Start; ein Fehler hält nichts auf.
func afterUpdate(ctx context.Context, log *slog.Logger) {
	exe, err := serviceBinary()
	if err != nil {
		log.Warn("Eintrag im Startmenü", "err", err)
		return
	}
	if err := writeLicense(filepath.Dir(exe)); err != nil {
		log.Warn("Lizenz im Programmordner", "err", err)
	}
	lnk, err := shortcutPath()
	if err != nil {
		log.Warn("Eintrag im Startmenü", "err", err)
		return
	}
	switch created, err := ensureShortcut(ctx, lnk, exe); {
	case err != nil:
		log.Warn("Eintrag im Startmenü", "err", err)
	case created:
		log.Info("Eintrag im Startmenü angelegt", "datei", lnk)
	}
}

// swapCmd ist der Hilfsprozess: Dienst beenden, Datenbank und Programmdatei
// sichern, neue Datei einsetzen, starten, auf die Bereitmeldung warten,
// sonst alles zurück (E30).
func swapCmd(args []string) error {
	fs := flag.NewFlagSet("paket tausch", flag.ExitOnError)
	data := dataFlag(fs)
	exe := fs.String("exe", "", "Programmdatei des Dienstes")
	newExe := fs.String("new", "", "neue Programmdatei")
	to := fs.String("to", "", "neue Version")
	revert := fs.Bool("revert", false, "vorige Version wiederherstellen")
	restoreDB := fs.Bool("restore-db", false, "beim Wiederherstellen auch die Datenbank zurück")
	fs.Parse(args)
	os.MkdirAll(filepath.Join(*data, "log"), 0o700)
	logf, err := os.OpenFile(filepath.Join(*data, "log", "update.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	log := slog.New(slog.NewTextHandler(logf, nil))
	s, err := update.LoadSwap(*data)
	if err != nil || s == nil || s.Phase != update.PhaseRunning {
		log.Error("Tausch ohne laufenden Stand", "err", err)
		return errors.New("kein laufender Tausch")
	}
	finish := func(phase, reason string) error {
		s.Phase, s.Reason, s.Finished = phase, reason, time.Now().UTC()
		if err := update.SaveSwap(*data, *s); err != nil {
			log.Error("Stand speichern", "err", err)
		}
		log.Info("Tausch beendet", "phase", phase, "grund", reason)
		if phase != update.PhaseDone {
			return errors.New(reason)
		}
		return nil
	}
	if *revert {
		return finishRevert(*data, *exe, *restoreDB, s, log, finish)
	}
	log.Info("Tausch beginnt", "von", s.From, "nach", *to, "datei", *exe)
	if err := stopService(log); err != nil {
		return finish(update.PhaseFailed, "Dienst ließ sich nicht beenden: "+err.Error())
	}
	db := filepath.Join(*data, "winfleet.db")
	prev := update.PrevDir(*data)
	os.RemoveAll(prev)
	if err := os.MkdirAll(prev, 0o700); err != nil {
		startService(log)
		return finish(update.PhaseFailed, err.Error())
	}
	if err := backupDB(db, filepath.Join(prev, "winfleet.db")); err != nil {
		startService(log)
		return finish(update.PhaseFailed, "Datenbank sichern: "+err.Error())
	}
	dbv, _ := store.FileVersion(context.Background(), filepath.Join(prev, "winfleet.db"))
	if err := update.CopyFile(*exe, filepath.Join(prev, "winfleet-server.exe")); err != nil {
		startService(log)
		return finish(update.PhaseFailed, "Programmdatei sichern: "+err.Error())
	}
	if err := update.SavePrev(*data, update.Prev{Version: s.From, DBVersion: dbv, At: time.Now().UTC()}); err != nil {
		startService(log)
		return finish(update.PhaseFailed, err.Error())
	}
	os.Remove(update.ReadyFile(*data))
	if err := replaceExe(*exe, *newExe); err != nil {
		restoreExe(*exe, prev, log)
		startService(log)
		return finish(update.PhaseRolledBack, "Programmdatei ersetzen: "+err.Error())
	}
	reason := ""
	if err := startService(log); err != nil {
		reason = "Dienst startet nicht: " + err.Error()
	} else if err := waitReady(*data, *to, update.ReadyTimeout); err != nil {
		reason = err.Error()
	}
	if reason == "" {
		os.Remove(*exe + ".alt")
		return finish(update.PhaseDone, "")
	}
	log.Warn("Neuer Server nicht bereit, Rücksprung", "grund", reason)
	stopService(log)
	restoreExe(*exe, prev, log)
	if err := restoreDBFile(db, filepath.Join(prev, "winfleet.db")); err != nil {
		log.Error("Datenbank zurück", "err", err)
		reason += "; Datenbank zurück gescheitert: " + err.Error()
	}
	startService(log)
	return finish(update.PhaseRolledBack, reason)
}

func finishRevert(data, exe string, restoreDB bool, s *update.Swap, log *slog.Logger, finish func(string, string) error) error {
	prev := update.PrevDir(data)
	log.Info("Rücksprung beginnt", "von", s.From, "nach", s.To, "datenbank", restoreDB)
	if err := stopService(log); err != nil {
		return finish(update.PhaseFailed, "Dienst ließ sich nicht beenden: "+err.Error())
	}
	if err := replaceExe(exe, filepath.Join(prev, "winfleet-server.exe")); err != nil {
		startService(log)
		return finish(update.PhaseFailed, "Programmdatei ersetzen: "+err.Error())
	}
	if restoreDB {
		if err := restoreDBFile(filepath.Join(data, "winfleet.db"), filepath.Join(prev, "winfleet.db")); err != nil {
			log.Error("Datenbank zurück", "err", err)
		}
	}
	if err := startService(log); err != nil {
		return finish(update.PhaseFailed, "Dienst startet nicht: "+err.Error())
	}
	os.Remove(exe + ".alt")
	os.RemoveAll(prev)
	s.Phase, s.Finished = update.PhaseDone, time.Now().UTC()
	update.SaveSwap(data, *s)
	log.Info("Rücksprung fertig")
	return nil
}

// rollbackUpdate stellt die vorige Version wieder her (Menü und
// Kommandozeile). Die Datenbank geht nur zurück, wenn sich ihr Schema seit
// dem Update geändert hat; dann ist alles seitdem verloren.
func rollbackUpdate(data string, actor store.Actor, out io.Writer, ask func(string) bool) error {
	if err := ownBinary(); err != nil {
		return err
	}
	p, err := update.LoadPrev(data)
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("keine vorige Version aufgehoben")
	}
	exe, err := serviceBinary()
	if err != nil {
		return err
	}
	cur, err := store.FileVersion(context.Background(), filepath.Join(data, "winfleet.db"))
	if err != nil {
		return err
	}
	restoreDB := cur != p.DBVersion
	fmt.Fprintf(out, "Vorige Version: Server %s, aufgehoben am %s. Installiert: %s.\n", p.Version, p.At.Local().Format("2006-01-02 15:04"), Version)
	if restoreDB {
		fmt.Fprintf(out, "ACHTUNG: Das Update hat die Datenbank geändert (Schema %d → %d). Sie geht auf den Stand vom %s zurück;\n"+
			"alles seitdem ist verloren (Aufträge, Ergebnisse, Einstellungen, Audit-Log). Die PCs senden offene Ergebnisse erneut.\n",
			p.DBVersion, cur, p.At.Local().Format("2006-01-02 15:04"))
	} else {
		fmt.Fprintln(out, "Die Datenbank bleibt, wie sie ist; nur die Programmdatei geht zurück.")
	}
	if !ask("Vorige Version wiederherstellen?") {
		return errors.New("abgebrochen")
	}
	// Bleibt die Datenbank, steht der Rücksprung gleich im Audit-Log. Geht
	// sie zurück, ginge der Eintrag mit; dann trägt ihn der vorige Server
	// nach dem Start ein (ab 0.9.16), sonst steht er nur in update.log.
	if !restoreDB {
		if st, err := openStore(data); err == nil {
			st.Record(context.Background(), actor, "update.revert", "server:"+p.Version, fmt.Sprintf("Rücksprung %s → %s, Datenbank bleibt", Version, p.Version), time.Now())
			st.Close()
		}
	}
	helperDir := filepath.Join(update.Dir(data), "helper")
	os.RemoveAll(helperDir)
	os.MkdirAll(helperDir, 0o700)
	helper := filepath.Join(helperDir, "winfleet-server.exe")
	self, _ := os.Executable()
	if err := update.CopyFile(self, helper); err != nil {
		return err
	}
	s := update.Swap{From: Version, To: p.Version, Actor: actor.User, Manual: true, Phase: update.PhaseRunning, Started: time.Now().UTC(), Reported: !restoreDB}
	if err := update.SaveSwap(data, s); err != nil {
		return err
	}
	args := []string{"paket", "tausch", "-data", data, "-exe", exe, "-revert"}
	if restoreDB {
		args = append(args, "-restore-db")
	}
	cmd := exec.Command(helper, args...)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("Rücksprung: %w (Protokoll %s)", err, filepath.Join(data, "log", "update.log"))
	}
	fmt.Fprintf(out, "Server %s läuft wieder.\n", p.Version)
	return nil
}

func backupDB(db, dst string) error {
	st, err := store.Open(context.Background(), db)
	if err != nil {
		return err
	}
	defer st.Close()
	os.Remove(dst)
	return st.Backup(context.Background(), dst)
}

func restoreDBFile(db, src string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return update.CopyFile(src, db)
}

// replaceExe setzt newExe an die Stelle von exe. Eine laufende Datei lässt
// sich unter Windows umbenennen, aber nicht überschreiben (etwa das Menü).
func replaceExe(exe, newExe string) error {
	alt := exe + ".alt"
	os.Remove(alt)
	if err := os.Rename(exe, alt); err != nil {
		return err
	}
	if err := update.CopyFile(newExe, exe); err != nil {
		os.Rename(alt, exe)
		return err
	}
	return nil
}

func restoreExe(exe, prev string, log *slog.Logger) {
	if err := replaceExe(exe, filepath.Join(prev, "winfleet-server.exe")); err != nil {
		log.Error("Programmdatei zurück", "err", err)
	}
}

func waitReady(data, version string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if r, err := update.LoadReady(data); err == nil && r.Version == version {
			return nil
		}
		if run, err := serviceRunning(); err == nil && !run {
			return errors.New("Dienst hat sich nach dem Start beendet")
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("keine Bereitmeldung von %s binnen %v", version, timeout)
}

func stopService(log *slog.Logger) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	deadline := time.Now().Add(stopTimeout + 15*time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			log.Info("Dienst beendet")
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("Dienst beendet sich nicht")
}

func startService(log *slog.Logger) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	log.Info("Dienst gestartet")
	return nil
}
