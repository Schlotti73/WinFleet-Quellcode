package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/inventory"
	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/schedule"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/agent/wu"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Winget bündelt die Befehle inventory.scan, winget.upgrade und den
// winget-Teil von run.now (M3), dazu das tägliche Inventar.
type Winget struct {
	Engine    *winget.Engine
	Inventory *inventory.Store
	Log       *slog.Logger
	Now       func() time.Time

	// StartDelay: So lange nach dem Start wartet das tägliche Inventar,
	// damit es den Systemstart nicht ausbremst.
	StartDelay time.Duration
	// RetryEvery: Abstand zwischen zwei Versuchen, wenn das tägliche
	// Inventar scheitert.
	RetryEvery time.Duration

	// WU ist der Teil Windows Update (M6); nil: not_implemented.
	WU *wu.Engine
	// Updates hält den Stand der Suche nach Windows-Updates für die
	// Übersicht (E34); nil: keine automatische Suche.
	Updates *wu.StatusStore
	// AutoUpdate hält vor jedem Teil Windows Update die automatische
	// Installation von Windows aus (E19). Nil: unverändert (Entwicklung).
	AutoUpdate AutoUpdate
	// System führt Neustarts aus und meldet Nutzer und Neustartstatus.
	System System
	// RebootGrace: So lange wartet ein Lauf nach dem Auslösen auf das Ende
	// des Dienstes, bevor er den Neustart als abgebrochen meldet (Standard:
	// Frist plus 10 Minuten). SettleAfterBoot: Pause nach dem Neustart,
	// bevor Windows Update erneut sucht.
	RebootGrace     func(delaySeconds int) time.Duration
	SettleAfterBoot time.Duration

	// Policy liefert die lokale Policy (Wartungsfenster für die Angaben zum
	// Lauf). Nil: Standard.
	Policy func() protocol.Policy

	// Progress nimmt Fortschrittsmeldungen für die Live-Anzeige entgegen
	// und darf nicht blockieren. Nil: keine Meldungen.
	Progress func(protocol.Progress)

	// Remover entfernt Programme, die nicht aus winget stammen (E40).
	Remover Remover
	// Awake hält den PC während eines Auftrags wach, der installiert oder
	// entfernt (I14, awake.Hold). Nil: nicht wachhalten (Tests).
	Awake func() (release func(), err error)

	mu      sync.Mutex
	started time.Time
	lastTry time.Time
	soon    bool // Inventar bald erheben, auch wenn es nicht fällig ist
}

// InventorySoon lässt das nächste tägliche Inventar sofort nach der
// Startpause laufen, etwa nach einem unterbrochenen Uninstall-Install.
func (w *Winget) InventorySoon() {
	w.mu.Lock()
	w.soon, w.lastTry = true, time.Time{}
	w.mu.Unlock()
}

// NewWinget setzt die Standardwerte.
func NewWinget(e *winget.Engine, inv *inventory.Store, log *slog.Logger) *Winget {
	if log == nil {
		log = slog.Default()
	}
	return &Winget{Engine: e, Inventory: inv, Log: log, Now: time.Now, StartDelay: 2 * time.Minute,
		RetryEvery: time.Hour, started: time.Now()}
}

// Register trägt die Befehle ein.
func (w *Winget) Register(d *Dispatcher) {
	d.Handle(protocol.CmdInventoryScan, w.withProgress(w.scan))
	d.Handle(protocol.CmdWingetUpgrade, w.withProgress(w.keepAwake(w.upgrade)))
	d.Handle(protocol.CmdRunNow, w.withProgress(w.keepAwake(w.runNow)))
	d.Handle(protocol.CmdWUScan, w.withProgress(w.wuScan))
	d.Handle(protocol.CmdWUInstall, w.withProgress(w.keepAwake(w.wuInstall)))
	d.Handle(protocol.CmdSystemReboot, w.withProgress(w.systemReboot))
	d.Handle(protocol.CmdWingetSearch, w.withProgress(w.search))
	d.Handle(protocol.CmdWingetInstall, w.withProgress(w.keepAwake(w.install)))
	d.Handle(protocol.CmdWingetUninstall, w.withProgress(w.keepAwake(w.uninstall)))
	d.Handle(protocol.CmdWingetReinstall, w.withProgress(w.keepAwake(w.reinstall)))
	d.Handle(protocol.CmdInventoryMeasure, w.withProgress(w.measure))
	d.Handle(protocol.CmdSoftwareRemove, w.withProgress(w.keepAwake(w.remove)))
}

// keepAwake hält den PC wach, solange ein Auftrag installiert oder
// entfernt (I14). Scheitert das, läuft der Auftrag trotzdem.
func (w *Winget) keepAwake(h handlerFunc) handlerFunc {
	return func(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
		if w.Awake == nil {
			return h(ctx, c, params)
		}
		release, err := w.Awake()
		if err != nil {
			w.Log.Warn("PC lässt sich während des Auftrags nicht wachhalten", "befehl", c.Name, "err", err)
		} else {
			w.Log.Info("PC bleibt während des Auftrags wach", "befehl", c.Name)
		}
		defer release()
		return h(ctx, c, params)
	}
}

type handlerFunc = func(ctx context.Context, c protocol.Command, params any) jobs.Outcome

// withProgress hängt einen Reporter für den Auftrag an den Kontext. Er
// nummeriert die Meldungen und bereinigt Texte, damit eine seltsame
// Meldung aus winget nicht am Server scheitert.
func (w *Winget) withProgress(h handlerFunc) handlerFunc {
	return func(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
		ctx = winget.WithCommand(ctx, c.ID)
		if w.Progress == nil {
			return h(ctx, c, params)
		}
		var mu sync.Mutex
		seq := 0
		rep := func(p protocol.Progress) {
			mu.Lock()
			seq++
			p.Seq = seq
			mu.Unlock()
			p.CommandID, p.At = c.ID, w.Now().UTC()
			for _, f := range []*string{&p.Part, &p.Name, &p.From, &p.To, &p.Outcome, &p.Error, &p.Detail} {
				*f = clipRunes(protocol.CleanField(*f), 300)
			}
			if p.Package != "" && !protocol.ValidPackageID(p.Package) {
				p.Package = ""
			}
			w.Progress(p)
		}
		return h(winget.WithReporter(ctx, rep), c, params)
	}
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// refresh erhebt das Inventar und legt es zur Lieferung ab.
func (w *Winget) refresh(ctx context.Context) (protocol.Inventory, error) {
	inv, err := w.Engine.Inventory(ctx)
	if err != nil {
		return inv, err
	}
	if err := w.Inventory.Update(inv); err != nil {
		return inv, fmt.Errorf("Inventar ablegen: %w", err)
	}
	return inv, nil
}

// refreshAfterRun erhebt das Inventar nach einem Lauf (E17). Ein Fehler
// ändert das Ergebnis des Laufs nicht, er steht nur im Log.
func (w *Winget) refreshAfterRun(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if _, err := w.refresh(ctx); err != nil {
		w.Log.Warn("Inventar nach dem Lauf gescheitert", "err", err)
	}
}

// DailyInventory ist der Leerlauf-Haken der Warteschlange: Ist das Inventar
// älter als einen Tag oder fehlt es, wird es neu erhoben.
func (w *Winget) DailyInventory(ctx context.Context) {
	now := w.Now()
	w.mu.Lock()
	if now.Sub(w.started) < w.StartDelay || (!w.soon && !w.Inventory.Due(now)) || (!w.lastTry.IsZero() && now.Sub(w.lastTry) < w.RetryEvery) {
		w.mu.Unlock()
		return
	}
	w.lastTry, w.soon = now, false
	w.mu.Unlock()
	inv, err := w.refresh(ctx)
	if err != nil {
		if ctx.Err() == nil {
			w.Log.Warn("tägliches Inventar gescheitert, neuer Versuch später", "err", err, "in", w.RetryEvery)
		}
		return
	}
	w.Log.Info("tägliches Inventar erhoben", "pakete", len(inv.Packages), "updates", len(winget.Upgradable(inv)))
}

// DailyUpdates ist der zweite Leerlauf-Haken: Ist die letzte Suche nach
// Windows-Updates einen Tag her, sucht der Agent erneut (E34). Installiert
// wird dabei nichts.
func (w *Winget) DailyUpdates(ctx context.Context) {
	if w.WU == nil || w.Updates == nil {
		return
	}
	now := w.Now()
	w.mu.Lock()
	early := now.Sub(w.started) < w.StartDelay
	w.mu.Unlock()
	if early || !w.Updates.Due(now, w.RetryEvery) {
		return
	}
	scan, err := w.searchUpdates(ctx)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		w.Log.Warn("Suche nach Windows-Updates gescheitert, neuer Versuch später", "err", err, "in", w.RetryEvery)
	default:
		w.Log.Info("Nach Windows-Updates gesucht", "gefunden", len(scan.Updates))
	}
}

// searchUpdates sucht und hält das Ergebnis für den Server fest.
func (w *Winget) searchUpdates(ctx context.Context) (wu.ScanOut, error) {
	scan, err := w.WU.Scan(ctx)
	if err == nil && scan.HResult != 0 {
		err = &searchError{hresult: scan.HResult}
	}
	if ctx.Err() == nil {
		w.noteUpdates(scan.Updates, nil, err)
	}
	return scan, err
}

// searchError ist eine Suche, die Windows Update selbst abgelehnt hat.
type searchError struct{ hresult int32 }

func (e *searchError) Error() string {
	return fmt.Sprintf("Suche gescheitert, HRESULT 0x%08X", uint32(e.hresult))
}

// noteUpdates speichert das Ergebnis einer Suche. done sind Kennungen, die
// seither installiert wurden.
func (w *Winget) noteUpdates(updates []wu.Update, done map[string]bool, err error) {
	if w.Updates == nil {
		return
	}
	if err == nil {
		err = w.Updates.Found(wu.Pending(updates, done), w.Now())
	} else {
		f := searchFailure(err)
		err = w.Updates.Failed(f.Error, f.Detail, w.Now())
	}
	if err != nil {
		w.Log.Warn("Stand der Windows-Update-Suche nicht gespeichert", "err", err)
	}
}

func searchFailure(err error) jobs.Outcome {
	var se *searchError
	if errors.As(err, &se) {
		return jobs.Outcome{Status: protocol.AckFailed, Error: "search_failed", Detail: err.Error()}
	}
	var re *wu.RunError
	if errors.As(err, &re) {
		return FromRunError(re.Err, re.Stderr)
	}
	return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeScript, Detail: err.Error()}
}

func (w *Winget) scan(ctx context.Context, _ protocol.Command, _ any) jobs.Outcome {
	inv, err := w.refresh(ctx)
	if err != nil {
		return inventoryFailure(err)
	}
	d := protocol.InventoryScanData{Packages: len(inv.Packages), Updates: len(winget.Upgradable(inv)),
		NotUpdatable: len(winget.NotUpdatable(inv))}
	for _, p := range inv.Packages {
		if p.Source == protocol.SourceWinget {
			d.Winget++
		}
	}
	detail := fmt.Sprintf("%d Pakete, davon %d aus winget, %d Updates", d.Packages, d.Winget, d.Updates)
	if d.NotUpdatable > 0 {
		detail += fmt.Sprintf(", %d weitere als SYSTEM nicht aktualisierbar", d.NotUpdatable)
	}
	return done(d, detail)
}

func inventoryFailure(err error) jobs.Outcome {
	var re *winget.RunError
	if errors.As(err, &re) {
		return FromRunError(re.Err, re.Stderr)
	}
	return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeScript, Detail: err.Error()}
}

func (w *Winget) upgrade(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.PackageParams)
	r := w.Engine.Upgrade(ctx, p.ID, "")
	w.refreshAfterRun(ctx)
	out := done(protocol.UpgradeData{Package: r}, describe(r))
	if !r.Succeeded() {
		// Auch not_updatable: Ein ausdrücklich verlangtes Upgrade ist nicht
		// geschehen.
		out.Status, out.Error = protocol.AckFailed, packageCode(r)
	}
	return out
}

func packageCode(r protocol.PackageResult) string {
	if r.Error != "" {
		return r.Error
	}
	return r.Outcome
}

func describe(r protocol.PackageResult) string {
	s := fmt.Sprintf("%s: %s", r.ID, r.Outcome)
	switch {
	case r.FromVersion != "" && r.ToVersion != "":
		s += fmt.Sprintf(" (%s → %s)", r.FromVersion, r.ToVersion)
	case r.ToVersion != "": // Installation: vorher nichts da
		s += " (" + r.ToVersion + ")"
	case r.FromVersion != "": // Entfernen: danach nichts da
		s += " (war " + r.FromVersion + ")"
	}
	if r.Attempts > 0 {
		s += fmt.Sprintf(", %d %s", r.Attempts, map[bool]string{true: "Versuch", false: "Versuche"}[r.Attempts == 1])
	}
	if r.Error != "" {
		s += ", " + r.Error
	}
	if r.InstallerErrorCode != 0 {
		s += fmt.Sprintf(", Installer %d", r.InstallerErrorCode)
	}
	return s
}

// scheduleInfo beschreibt, wie der Lauf zustande kam: aus dem Zeitplan
// (Angaben der Warteschlange) oder von Hand, dann mit der Frage, ob er
// gerade in einem Wartungsfenster liegt.
func (w *Winget) scheduleInfo(ctx context.Context) *protocol.ScheduleInfo {
	if m := jobs.MetaFrom(ctx); m != nil && m.Schedule != nil {
		info := *m.Schedule
		return &info
	}
	p := protocol.DefaultPolicy()
	if w.Policy != nil {
		p = w.Policy()
	}
	return &protocol.ScheduleInfo{Kind: protocol.RunKindManual, InWindow: schedule.InWindow(p, w.Now(), time.Local)}
}

func (w *Winget) wingetPart(ctx context.Context) *protocol.PartResult {
	inv, err := w.refresh(ctx)
	if err != nil {
		f := inventoryFailure(err)
		return &protocol.PartResult{Status: protocol.PartFailed, Error: f.Error, Detail: "Inventar vor dem Upgrade: " + f.Detail}
	}
	winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressInventory, Detail: fmt.Sprintf("%d Einträge, %d Updates, %d nicht aktualisierbar",
		len(inv.Packages), len(winget.Upgradable(inv)), len(winget.NotUpdatable(inv)))})
	results := w.Engine.UpgradeAll(ctx, inv)
	if len(results) > 0 {
		w.refreshAfterRun(ctx)
	}
	part := &protocol.PartResult{Status: protocol.PartDone, Packages: results}
	counts := map[string]int{}
	failed := 0
	for _, r := range results {
		counts[r.Outcome]++
		if r.Failed() {
			failed++
		}
	}
	if failed > 0 {
		part.Status, part.Error = protocol.PartFailed, protocol.ErrCodePackageFailed
	}
	part.Detail = summary(len(results), counts)
	return part
}

func summary(n int, counts map[string]int) string {
	if n == 0 {
		return "keine Updates verfügbar"
	}
	order := []struct{ key, text string }{
		{protocol.OutcomeMissingAfterFailure, "fehlen nach Uninstall-Install"},
		{protocol.OutcomeUpgraded, "aktualisiert"},
		{protocol.OutcomeReinstalled, "per Uninstall-Install neu installiert"},
		{protocol.OutcomeRestored, "alte Version wiederhergestellt"},
		{protocol.OutcomeRebootRequired, "nach Neustart wirksam"},
		{protocol.OutcomeUpToDate, "inzwischen aktuell"},
		{protocol.OutcomeExcluded, "ausgenommen"},
		{protocol.OutcomeFailed, "fehlgeschlagen"},
		{protocol.OutcomeTimeout, "Zeitlimit"},
		{protocol.OutcomeUnclear, "unklar"},
		{protocol.OutcomeMissingAfter, "danach nicht mehr installiert"},
		{protocol.OutcomeNotUpdatable, "als SYSTEM nicht aktualisierbar (MSIX)"},
		{protocol.OutcomeNotInstalled, "nicht installiert"},
		{protocol.OutcomeNotWinget, "nicht aus winget"},
		{protocol.OutcomeAmbiguous, "mehrdeutig"},
	}
	var parts []string
	for _, o := range order {
		if c := counts[o.key]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, o.text))
		}
	}
	return fmt.Sprintf("%d Pakete: %s", n, strings.Join(parts, ", "))
}

func done(data any, detail string) jobs.Outcome {
	b, err := json.Marshal(data)
	if err != nil {
		return jobs.Outcome{Status: protocol.AckFailed, Error: "internal", Detail: err.Error()}
	}
	return jobs.Outcome{Status: protocol.AckDone, Detail: detail, Data: b}
}
