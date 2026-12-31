package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// paketCmd: Update des Servers aus Paketen (E29, E30). „wfs update“
// verteilt weiter Agent-Versionen an PCs.
func paketCmd(args []string) error {
	if len(args) < 1 {
		return errors.New("paket suchen|status|install [<zip>]|zurueck")
	}
	fs := flag.NewFlagSet("paket "+args[0], flag.ExitOnError)
	data := dataFlag(fs)
	yes := fs.Bool("yes", false, "ohne Rückfrage")
	switch args[0] {
	case "tausch":
		// Nur der Hilfsprozess; siehe paket_windows.go.
		return swapCmd(args[1:])
	case "suchen", "status":
		fs.Parse(args[1:])
		if err := checkDataDir(*data); err != nil {
			return err
		}
		cfg, err := updateConfig(*data)
		if err != nil {
			return err
		}
		var st update.Status
		if args[0] == "suchen" {
			if err := ownBinary(); err != nil {
				return err
			}
			st, err = consoleCheck(context.Background(), *data, cfg, os.Stdout)
		} else {
			st, err = update.LoadStatus(*data)
		}
		printStatus(os.Stdout, st, cfg)
		return err
	case "install":
		fs.Parse(args[1:])
		if err := checkDataDir(*data); err != nil {
			return err
		}
		pkg := fs.Arg(0)
		return installUpdate(context.Background(), *data, nil, pkg, cliActor, os.Stdout, func(q string) bool { return *yes || confirm(q) })
	case "zurueck", "zurück":
		fs.Parse(args[1:])
		if err := checkDataDir(*data); err != nil {
			return err
		}
		return rollbackUpdate(*data, cliActor, os.Stdout, func(q string) bool { return *yes || confirm(q) })
	}
	return errors.New("paket suchen|status|install [<zip>]|zurueck")
}

// ownBinary verweigert Suche, Installation und Rücksprung aus einer anderen
// Programmdatei als der des Dienstes. Sie rechnete mit ihrer eigenen
// Version als „installiert“ und könnte so ein älteres Paket als neuer
// ansehen und den Dienst zurücksetzen (VM-Probe H3, 2026-12-21: Menü aus
// dem entpackten 0.9.90 neben einem Dienst 0.9.94).
func ownBinary() error {
	if svc, foreign := foreignBinary(); foreign {
		return fmt.Errorf("Dieses Programm (WinFleet %s) ist nicht das des Dienstes. Suchen, Installieren und Rücksprung bitte mit %s, sonst gälte die falsche Version als installiert", Version, svc)
	}
	return nil
}

func newChecker(data string) *update.Checker {
	repo := openRepo(data)
	return &update.Checker{Data: data, Key: repo.CurrentKey(), Former: repo.FormerKeys(), Reserve: repo.Reserve, Current: Version}
}

// consoleCheck sucht für Kommandozeile und Menü und sagt, wenn es auf eine
// andere Suche wartet, etwa die des Dienstes kurz nach dem Start.
func consoleCheck(ctx context.Context, data string, cfg update.Config, out io.Writer) (update.Status, error) {
	fmt.Fprintf(out, "Suche im Kanal „%s“ unter %s …\n", cfg.Channel, cfg.Source)
	k := newChecker(data)
	k.Waiting = func() {
		fmt.Fprintln(out, "Eine andere Suche läuft schon, etwa die des Dienstes. Warte auf ihr Ende …")
	}
	return k.Check(ctx, cfg)
}

// missingText erklärt ein bekanntes Update, dessen Paket nicht mehr da ist.
func missingText(version string) string {
	return fmt.Sprintf("WinFleet %s ist bekannt, das Paket liegt aber nicht mehr hier, etwa nach einem Rücksprung. Eine neue Suche lädt es wieder.", version)
}

// updateConfig liest die Einstellungen aus der Datenbank.
func updateConfig(data string) (update.Config, error) {
	st, err := openStore(data)
	if err != nil {
		return update.Config{}, err
	}
	defer st.Close()
	return storeUpdateConfig(context.Background(), st)
}

func storeUpdateConfig(ctx context.Context, st *store.Store) (update.Config, error) {
	list, err := st.Settings(ctx)
	if err != nil {
		return update.Config{}, err
	}
	vals := map[string]json.RawMessage{}
	for _, s := range list {
		if s.Scope == store.ScopeGlobal {
			vals[s.Key] = s.Value
		}
	}
	return update.ParseSettings(vals, Version), nil
}

func printStatus(w io.Writer, st update.Status, cfg update.Config) {
	if !cfg.Enabled {
		fmt.Fprintln(w, "Automatische Suche ist abgeschaltet (Einstellungen).")
	}
	if !st.CheckedAt.IsZero() {
		fmt.Fprintf(w, "Zuletzt gesucht: %s\n", st.CheckedAt.Local().Format("2006-01-02 15:04"))
	}
	if st.Error != "" {
		fmt.Fprintf(w, "Fehler: %s\n", st.Error)
	}
	if st.Warning != "" {
		fmt.Fprintf(w, "Warnung: %s\n", st.Warning)
	}
	// Ein installiertes Paket steht bis zur nächsten Suche noch im Stand;
	// wie Menü und Webinterface zählt nur ein neueres.
	if v := st.MissingUpdate(Version); v != "" {
		fmt.Fprintf(w, "%s Installiert: %s\n", missingText(v), Version)
		return
	}
	if st.Available == nil || release.Compare(st.Available.Version, Version) <= 0 {
		fmt.Fprintf(w, "Kein neueres Paket. Installiert: %s\n", Version)
		return
	}
	fmt.Fprintf(w, "Verfügbar: WinFleet %s (heruntergeladen und geprüft), installiert: %s\n", st.Available.Version, Version)
	if st.Contents != nil {
		fmt.Fprintf(w, "  Inhalt: %s\n", contentsText(*st.Contents))
	}
	if st.Available.Notes != "" {
		fmt.Fprintf(w, "  Hinweise: %s\n", st.Available.Notes)
	}
}

func contentsText(c update.Contents) string {
	s := ""
	if c.Server {
		s += "Server " + c.Version
	}
	if c.Agent != "" {
		if s != "" {
			s += ", "
		}
		s += "Agent " + c.Agent
		if c.Runtime != "" {
			s += " mit Laufzeitpaket " + c.Runtime
		}
		if c.Setup {
			s += " und Setup"
		}
	}
	if c.KeyChanges > 0 {
		s += fmt.Sprintf(", %d Schlüsselwechsel", c.KeyChanges)
	}
	return s
}

// installUpdate installiert ein Paket: das heruntergeladene oder eine Datei.
// Agent, Laufzeitpaket und Setup kommen in die Ablage (Freigabe bleibt ein
// eigener Schritt); ist ein neuerer Server dabei, übernimmt ein
// Hilfsprozess den Tausch.
// st ist die offene Datenbank des Dienstes; nil öffnet sie selbst.
func installUpdate(ctx context.Context, data string, st *store.Store, pkg string, actor store.Actor, out io.Writer, ask func(string) bool) error {
	if err := ownBinary(); err != nil {
		return err
	}
	unlock, err := lockInstall(data)
	if err != nil {
		return err
	}
	defer unlock()
	k := newChecker(data)
	var cont update.Contents
	if pkg == "" {
		st, err := update.LoadStatus(data)
		if err != nil {
			return err
		}
		if v := st.MissingUpdate(Version); v != "" {
			return errors.New(missingText(v))
		}
		if st.Available == nil {
			return errors.New("kein geprüftes Paket vorhanden; erst „paket suchen“ oder eine Datei angeben")
		}
		pkg = update.PackagePath(data, *st.Available)
		if cont, err = k.Verify(pkg, *st.Available); err != nil {
			return fmt.Errorf("Paket erneut geprüft: %w", err)
		}
	} else {
		if err := os.MkdirAll(update.Dir(data), 0o700); err != nil {
			return err
		}
		if cont, err = k.OpenLocalPackage(pkg); err != nil {
			return err
		}
	}
	newer := release.Compare(cont.Version, Version) > 0
	fmt.Fprintf(out, "Paket WinFleet %s geprüft: %s\n", cont.Version, contentsText(cont))
	if cont.Server && !newer {
		fmt.Fprintf(out, "Der Server im Paket ist nicht neuer als der installierte (%s) und wird nicht getauscht.\n", Version)
	}
	if cont.Agent == "" && cont.KeyChanges == 0 && !(cont.Server && newer) {
		return update.ErrNotNewer
	}
	if !ask("Jetzt installieren?") {
		return errors.New("abgebrochen")
	}
	dir, err := update.Extract(data, pkg, cont.Version)
	if err != nil {
		return err
	}
	if st == nil {
		if st, err = openStore(data); err != nil {
			return err
		}
		defer st.Close()
	}
	if cont.Agent != "" || cont.KeyChanges > 0 {
		if _, err := importReleaseDir(ctx, st, openRepo(data), dir, false, actor, out); err != nil {
			return err
		}
		if cont.Agent != "" {
			fmt.Fprintf(out, "Agent %s ist importiert. Freigeben und verteilen im Webinterface unter WinFleet-Updates, in Stufen (E23).\n", cont.Agent)
		}
	}
	detail := "Paket " + cont.Version + ": " + contentsText(cont)
	if err := st.Record(ctx, actor, "update.install", "server:"+cont.Version, detail, time.Now()); err != nil {
		return err
	}
	if !cont.Server || !newer {
		return nil
	}
	return startSwap(data, filepath.Join(dir, release.ServerFileWindows), cont.Version, actor.User, out)
}

// lockInstall verhindert zwei Installationen zugleich (Doppelklick).
func lockInstall(data string) (func(), error) {
	if err := os.MkdirAll(update.Dir(data), 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(update.Dir(data), "install.lock")
	if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) > time.Hour {
		os.Remove(p) // liegengeblieben
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, errors.New("eine Installation läuft schon")
	}
	f.Close()
	return func() { os.Remove(p) }, nil
}

// afterStart läuft im Dienst nach dem Start: Bereitmeldung für den
// Hilfsprozess, dann das Ergebnis eines Tauschs ins Audit-Log. Nach einem
// gelungenen Tausch setzt der Hilfsprozess „fertig“ erst, wenn er die
// Bereitmeldung sieht; deshalb wartet reportSwap darauf (VM-Probe H3,
// 2026-12-21: vorher fehlte update.done im Audit-Log).
func afterStart(ctx context.Context, data string, st *store.Store, log *slog.Logger, publish func()) {
	if err := update.WriteReady(data, Version, time.Now()); err != nil {
		log.Warn("Bereitmeldung schreiben", "err", err)
	}
	go func() {
		if reportSwap(ctx, data, st, log, swapPoll, update.ReadyTimeout+time.Minute, publish) {
			afterUpdate(ctx, log)
		}
	}()
}

// swapPoll ist der Abstand, in dem reportSwap auf das Ende des Tauschs schaut.
var swapPoll = 2 * time.Second

// reportSwap trägt das Ergebnis eines Tauschs einmal ins Audit-Log ein.
// Läuft der Tausch noch, wartet es höchstens wait darauf. updated ist genau
// einmal je gelungenem Update wahr. publish weckt die offenen Seiten, sobald
// das Ergebnis feststeht; sonst stünde dort bis zu einer Minute „läuft“.
func reportSwap(ctx context.Context, data string, st *store.Store, log *slog.Logger, poll, wait time.Duration, publish func()) (updated bool) {
	deadline := time.Now().Add(wait)
	for {
		// Ein Lesefehler kann kurz auftreten, wenn der Hilfsprozess die
		// Datei gerade ersetzt (Windows): dann erneut versuchen.
		s, err := update.LoadSwap(data)
		switch {
		case err == nil && (s == nil || s.Reported):
			return false
		case err == nil && s.Phase != update.PhaseRunning:
			publish()
			recordSwap(ctx, data, st, log, s)
			return s.Phase == update.PhaseDone && !s.Manual
		}
		if time.Now().After(deadline) {
			if err != nil {
				log.Warn("Stand des Tauschs nicht lesbar", "err", err)
			} else {
				log.Warn("Tausch ohne Ergebnis", "von", s.From, "nach", s.To)
			}
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
		}
	}
}

func recordSwap(ctx context.Context, data string, st *store.Store, log *slog.Logger, s *update.Swap) {
	a := store.Actor{User: s.Actor}
	action, detail := "update.done", fmt.Sprintf("Server %s → %s", s.From, s.To)
	switch {
	case s.Manual:
		action, detail = "update.revert", fmt.Sprintf("Server %s → %s (vorige Version wiederhergestellt)", s.From, s.To)
	case s.Phase == update.PhaseRolledBack:
		action, detail = "update.rollback", fmt.Sprintf("Server %s → %s gescheitert, zurück auf %s: %s", s.From, s.To, s.From, s.Reason)
	case s.Phase == update.PhaseFailed:
		action, detail = "update.failed", fmt.Sprintf("Server %s → %s: %s", s.From, s.To, s.Reason)
	}
	if err := st.Record(ctx, a, action, "server:"+Version, detail, time.Now()); err != nil {
		log.Warn("Ergebnis des Updates ins Audit-Log", "err", err)
		return
	}
	log.Info("Update: "+action, "detail", detail)
	// Vermerken und Aufräumen nur unter der Sperre der Installation: Läuft
	// schon die nächste, löschte Cleanup ihren eben entpackten Ordner, und
	// SaveSwap überschriebe ihren Tausch (VM-Probe H3, 2026-12-21).
	unlock, err := waitInstallLock(ctx, data, swapPoll, update.ReadyTimeout)
	if err != nil {
		log.Warn("Aufräumen nach dem Update ausgelassen", "err", err)
		return
	}
	defer unlock()
	if cur, err := update.LoadSwap(data); err != nil || cur == nil || !cur.Started.Equal(s.Started) {
		return // inzwischen ein neuer Tausch, der sich selbst meldet
	}
	s.Reported = true
	if err := update.SaveSwap(data, *s); err != nil {
		log.Warn("Tausch als gemeldet vermerken", "err", err)
	}
	if action == "update.done" {
		cleanupPackages(data, log)
	}
}

// cleanupPackages räumt nach einem Update auf. Läuft gerade eine Suche,
// entfällt es bis zum nächsten Update, sonst verschwände ihre halb geladene
// Datei; ein schon gefundenes noch neueres Paket bleibt.
func cleanupPackages(data string, log *slog.Logger) {
	unlock, err := update.LockSearch(data)
	if err != nil {
		log.Info("Aufräumen nach dem Update ausgelassen, eine Update-Suche läuft", "err", err)
		return
	}
	defer unlock()
	keep := ""
	if st, err := update.LoadStatus(data); err == nil && st.Available != nil && release.Compare(st.Available.Version, Version) > 0 {
		keep = st.Available.File
	}
	update.Cleanup(data, keep)
}

// waitInstallLock wartet höchstens wait auf die Sperre der Installation.
func waitInstallLock(ctx context.Context, data string, poll, wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	for {
		unlock, err := lockInstall(data)
		if err == nil || time.Now().After(deadline) {
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// updateLoop sucht im Dienst täglich nach Updates, die erste Suche eine
// Minute nach dem Start. Fehlt nach einem Rücksprung das Paket, sucht er
// schon früher.
func updateLoop(ctx context.Context, data string, st *store.Store, log *slog.Logger) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = time.Hour
		cfg, err := storeUpdateConfig(ctx, st)
		if err != nil || !cfg.Enabled {
			continue
		}
		prev, _ := update.LoadStatus(data)
		if !prev.SearchDue(Version, time.Now()) {
			continue
		}
		s, err := newChecker(data).Check(ctx, cfg)
		switch {
		case err != nil:
			log.Warn("Update-Suche", "err", err)
		case s.Available != nil:
			log.Info("Update verfügbar", "version", s.Available.Version)
		}
	}
}

// updateProblems sind die Befunde des Server-Updates für die Mail: ein
// verfügbares Paket, eine Warnung der Suche und ein gescheiterter Tausch
// der letzten 7 Tage. Jeder geht einmal raus und einmal als behoben.
func updateProblems(data, running string, now time.Time) []notify.Problem {
	var out []notify.Problem
	if st, err := update.LoadStatus(data); err == nil {
		if a := st.Available; a != nil && release.Compare(a.Version, running) > 0 {
			out = append(out, notify.Problem{Key: "update.available:" + a.Version,
				Text: "WinFleet " + a.Version + " ist verfügbar und geprüft; installieren im Webinterface unter WinFleet-Updates"})
		}
		if st.Warning != "" {
			out = append(out, notify.Problem{Key: "update.warning", Text: st.Warning})
		}
	}
	if s, err := update.LoadSwap(data); err == nil && s != nil && now.Sub(s.Finished) < 7*24*time.Hour &&
		(s.Phase == update.PhaseRolledBack || s.Phase == update.PhaseFailed) && !s.Manual {
		out = append(out, notify.Problem{Key: "update.swap:" + s.To,
			Text: fmt.Sprintf("Server-Update %s → %s gescheitert (%s)", s.From, s.To, s.Reason)})
	}
	return out
}
