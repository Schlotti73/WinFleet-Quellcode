// Package winget enthält die Abläufe für Inventar und Upgrades (M3).
//
// Die Skripte machen je Aufruf genau einen Schritt (ein Inventar, ein
// Upgrade-Versuch). Wiederholungen, Zeitlimit je Paket und die Bewertung des
// Ergebnisses liegen hier in Go, damit sie ohne Windows und ohne winget
// testbar sind und jeder Versuch seinen eigenen Prozessbaum mit Zeitlimit
// bekommt.
package winget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Scripter führt ein eingebettetes Skript aus (runner.Runner).
type Scripter interface {
	Run(ctx context.Context, script string, params any, timeout time.Duration) (runner.Result, error)
}

// Standardwerte nach E12 und E13.
const (
	DefaultRetries        = 2
	DefaultRetryDelay     = 2 * time.Minute
	DefaultPackageTimeout = 30 * time.Minute
	DefaultInventoryLimit = 10 * time.Minute
	// minAttempt: Bleibt vom Zeitlimit des Pakets weniger übrig, lohnt kein
	// weiterer Versuch mehr.
	minAttempt = time.Minute
)

// ExcludedFunc meldet, ob ein Paket ausgenommen ist, und den Grund (E16).
// Die Ausnahmen kommen mit M5; bis dahin ist nichts ausgenommen.
type ExcludedFunc func(id string) (bool, string)

// Engine führt Inventar und Upgrades aus.
type Engine struct {
	Scripts        Scripter
	Retries        int
	RetryDelay     time.Duration
	PackageTimeout time.Duration
	InventoryLimit time.Duration
	Excluded       ExcludedFunc
	// ReinstallAllowed meldet, ob nach einem gescheiterten Upgrade
	// automatisch Uninstall-Install laufen darf (E13, Freigabe je Paket).
	// Nil: nie.
	ReinstallAllowed func(id string) bool
	// Software ergänzt Größe und Entfernbarkeit (E39, E40); nil: ohne.
	Software Software
	// Journal speichert den Stand von Uninstall-Install; nil nur in Tests.
	Journal       *Journal
	SearchTimeout time.Duration
	Log           *slog.Logger
	Now           func() time.Time
	// Sleep wartet zwischen den Versuchen; Tests ersetzen es.
	Sleep func(ctx context.Context, d time.Duration) error
}

// New liefert eine Engine mit den Standardwerten.
func New(s Scripter, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{Scripts: s, Retries: DefaultRetries, RetryDelay: DefaultRetryDelay,
		PackageTimeout: DefaultPackageTimeout, InventoryLimit: DefaultInventoryLimit, Log: log,
		Now: time.Now, Sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Inventar

type rawPackage struct {
	ID               string  `json:"id"`
	Name             *string `json:"name"`
	Source           *string `json:"source"`
	InstalledVersion *string `json:"installed_version"`
	AvailableVersion *string `json:"available_version"`
	UpdateAvailable  bool    `json:"update_available"`
	InstallerType    *string `json:"installer_type"`
	InstalledID      *string `json:"installed_id"`
}

type inventoryOut struct {
	Packages []rawPackage `json:"packages"`
}

// Inventory liest alle Pakete, die winget unter SYSTEM sieht.
func (e *Engine) Inventory(ctx context.Context) (protocol.Inventory, error) {
	return e.inventory(ctx, nil)
}

// MeasuredInventory liest das Inventar und misst vorher die
// Installationsordner der Programme ohne Größenangabe (E39).
func (e *Engine) MeasuredInventory(ctx context.Context) (inv protocol.Inventory, d protocol.MeasureData, err error) {
	if e.Software == nil {
		return inv, d, errors.New("Angaben aus der Registry nicht verfügbar")
	}
	var merr error
	inv, err = e.inventory(ctx, func(ids []string) { d, merr = e.Software.Measure(ctx, ids) })
	if err == nil {
		err = merr
	}
	return inv, d, err
}

// Software ergänzt das Inventar aus der Registry (arp.Software).
type Software interface {
	Annotate(p *protocol.InventoryPackage, id string)
	Measure(ctx context.Context, ids []string) (protocol.MeasureData, error)
}

func (e *Engine) inventory(ctx context.Context, before func(ids []string)) (protocol.Inventory, error) {
	res, err := e.Scripts.Run(ctx, ps.Inventory, map[string]any{}, e.InventoryLimit)
	if err != nil {
		return protocol.Inventory{}, &RunError{Err: err, Stderr: res.Stderr}
	}
	inv, ids, err := parseInventory(res.Data, e.Now())
	if err != nil || e.Software == nil {
		return inv, err
	}
	if before != nil {
		before(ids)
	}
	count := map[string]int{}
	for _, id := range ids {
		count[id]++
	}
	for i := range inv.Packages {
		id := ids[i]
		if count[id] > 1 {
			id = "" // nicht eindeutig zugeordnet: keine Größe
		}
		e.Software.Annotate(&inv.Packages[i], id)
	}
	return inv, inv.Validate()
}

// ParseInventory wertet die Ausgabe von inventory.ps1 aus, ohne die Angaben
// aus der Registry.
func ParseInventory(data []byte, now time.Time) (protocol.Inventory, error) {
	inv, _, err := parseInventory(data, now)
	return inv, err
}

// parseInventory liefert zu jedem Paket auch die Kennung seines
// installierten Eintrags, unverändert aus winget und leer, wenn unbekannt.
func parseInventory(data []byte, now time.Time) (protocol.Inventory, []string, error) {
	var out inventoryOut
	if err := json.Unmarshal(data, &out); err != nil {
		return protocol.Inventory{}, nil, fmt.Errorf("Inventar unlesbar: %w", err)
	}
	var ids []string
	inv := protocol.Inventory{CollectedAt: now.UTC(), Packages: []protocol.InventoryPackage{}}
	for _, p := range out.Packages {
		id := protocol.CleanField(p.ID)
		if id == "" {
			continue
		}
		inv.Packages = append(inv.Packages, protocol.InventoryPackage{
			ID:               id,
			Name:             protocol.CleanField(str(p.Name)),
			Source:           protocol.CleanField(str(p.Source)),
			InstalledVersion: protocol.CleanField(str(p.InstalledVersion)),
			AvailableVersion: protocol.CleanField(str(p.AvailableVersion)),
			UpdateAvailable:  p.UpdateAvailable,
			InstallerType:    installerType(p.InstallerType),
		})
		if strings.HasPrefix(p.ID, `ARP\`) || strings.HasPrefix(p.ID, `MSIX\`) {
			ids = append(ids, p.ID) // Einträge ohne Quelle nennen sich selbst
		} else {
			ids = append(ids, str(p.InstalledID))
		}
		if len(inv.Packages) == protocol.MaxInventoryPackages {
			break
		}
	}
	return inv, ids, inv.Validate()
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Upgradable liefert die Pakete aus winget mit verfügbarem Update, in der
// Reihenfolge des Inventars. Pakete mit unzulässiger ID fallen heraus, weil
// für sie kein Befehl gebaut werden dürfte.
func Upgradable(inv protocol.Inventory) []protocol.InventoryPackage {
	up, _ := split(inv)
	return up
}

// NotUpdatable liefert die Pakete aus winget mit Update, die winget als
// SYSTEM nicht aktualisieren kann (MSIX).
func NotUpdatable(inv protocol.Inventory) []protocol.InventoryPackage {
	_, no := split(inv)
	return no
}

func split(inv protocol.Inventory) (up, no []protocol.InventoryPackage) {
	seen := map[string]bool{}
	for _, p := range inv.Packages {
		if p.Source != protocol.SourceWinget || !p.UpdateAvailable || !protocol.ValidPackageID(p.ID) || seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		if p.NotUpdatable() {
			no = append(no, p)
		} else {
			up = append(up, p)
		}
	}
	return up, no
}

// installerType normalisiert den Installationstyp aus dem Skript; Seltsames
// wird zu "unbekannt".
func installerType(s *string) string {
	v := strings.ToLower(str(s))
	if len(v) == 0 || len(v) > 32 {
		return ""
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return ""
		}
	}
	return v
}

// msixDetail erklärt not_updatable.
const msixDetail = "MSIX-Paket: winget meldet ein Update, kann es als SYSTEM aber nicht einspielen"

func notUpdatable(p protocol.InventoryPackage) protocol.PackageResult {
	return protocol.PackageResult{ID: p.ID, Name: p.Name, Outcome: protocol.OutcomeNotUpdatable,
		FromVersion: p.InstalledVersion, ToVersion: p.InstalledVersion, Detail: msixDetail}
}

// Upgrade

// pkgState ist ein Eintrag aus Get-WinGetPackage.
type pkgState struct {
	Name             *string `json:"name"`
	Source           *string `json:"source"`
	InstalledVersion *string `json:"installed_version"`
	AvailableVersion *string `json:"available_version"`
	UpdateAvailable  bool    `json:"update_available"`
	InstallerType    *string `json:"installer_type"`
}

type installOut struct {
	Status             string `json:"status"`
	InstallerErrorCode uint32 `json:"installer_error_code"`
	RebootRequired     bool   `json:"reboot_required"`
	ExtendedHResult    int32  `json:"extended_hresult"`
	ExtendedMessage    string `json:"extended_message"`
}

// Exitcodes von Installern, die einen Neustart verlangen: 3010
// (ERROR_SUCCESS_REBOOT_REQUIRED) und 1641 (ERROR_SUCCESS_REBOOT_INITIATED).
// winget setzt RebootRequired dafür nicht immer; im Pilot meldete SSMS 22
// Status Ok mit 3010 und ohne Flag, der Lauf hielt keinen Neustart für nötig.
const (
	installerRebootRequired  = 3010
	installerRebootInitiated = 1641
)

// UnmarshalJSON liest die Ausgabe und wertet die Exitcodes 3010 und 1641 als
// RebootRequired, an einer Stelle für Upgrade, Installation und Entfernen.
func (i *installOut) UnmarshalJSON(b []byte) error {
	type plain installOut
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*i = installOut(p)
	if i.InstallerErrorCode == installerRebootRequired || i.InstallerErrorCode == installerRebootInitiated {
		i.RebootRequired = true
	}
	return nil
}

type exceptionOut struct {
	HResult int32  `json:"hresult"`
	Type    string `json:"type"`
	Message string `json:"message"`
}

// attemptOut ist die Ausgabe von upgrade.ps1.
type attemptOut struct {
	Matches      int           `json:"matches"`
	Before       *pkgState     `json:"before"`
	Attempted    bool          `json:"attempted"`
	Install      *installOut   `json:"install"`
	Exception    *exceptionOut `json:"exception"`
	AfterMatches int           `json:"after_matches"`
	After        *pkgState     `json:"after"`
}

// Status von PSInstallResult, bei denen eine Wiederholung nichts ändert.
// Unbekannte Werte gelten als vorübergehend; die Zahl der Versuche bleibt
// trotzdem begrenzt.
var permanentStatus = map[string]bool{
	"BlockedByPolicy":              true,
	"InvalidOptions":               true,
	"ManifestError":                true,
	"NoApplicableInstallers":       true,
	"NoApplicableUpgrade":          true,
	"PackageAgreementsNotAccepted": true,
}

type verdict int

const (
	vSuccess verdict = iota
	vFinal           // endgültig, ohne Erfolg
	vRetry           // vorübergehend, Wiederholung sinnvoll
)

// Upgrade aktualisiert ein Paket mit bis zu Retries Wiederholungen innerhalb
// von PackageTimeout. Ein Fehlschlag wird gemeldet, nie weitergereicht: Das
// nächste Paket läuft trotzdem.
func (e *Engine) Upgrade(ctx context.Context, id, name string) protocol.PackageResult {
	res := protocol.PackageResult{ID: id, Name: name}
	if !protocol.ValidPackageID(id) {
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeInvalidParams
		return res
	}
	if e.Excluded != nil {
		if ex, reason := e.Excluded(id); ex {
			res.Outcome, res.Reason = protocol.OutcomeExcluded, reason
			return res
		}
	}
	var firstVersion *string
	e.withRetries(ctx, &res, func(n int, timeout time.Duration) verdict {
		return e.attempt(ctx, id, n, timeout, &res, &firstVersion)
	})
	return res
}

// withRetries ruft try bis zu Retries+1-mal innerhalb von PackageTimeout auf
// und wartet RetryDelay zwischen den Versuchen. try trägt sein Ergebnis
// selbst in res ein; withRetries setzt nur Abbruch, Zeitlimit und das Ende
// nach dem letzten Versuch.
func (e *Engine) withRetries(ctx context.Context, res *protocol.PackageResult, try func(n int, timeout time.Duration) verdict) {
	id := res.ID
	deadline := e.Now().Add(e.PackageTimeout)
	for attempt := 1; ; attempt++ {
		v := try(attempt, deadline.Sub(e.Now()))
		if ctx.Err() != nil {
			// Der Dienst endet; die Warteschlange meldet den Auftrag beim
			// nächsten Start als unterbrochen.
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeInterrupted
			return
		}
		switch v {
		case vSuccess, vFinal:
			return
		}
		if attempt > e.Retries {
			res.Outcome = protocol.OutcomeFailed
			return
		}
		wait := e.RetryDelay
		if deadline.Sub(e.Now())-wait < minAttempt {
			// Nach der Pause bliebe kein sinnvolles Zeitbudget. Status und
			// Codes des letzten Versuchs bleiben im Ergebnis stehen.
			res.Outcome, res.Error = protocol.OutcomeTimeout, protocol.ErrCodeTimeout
			res.Detail = clip(fmt.Sprintf("Zeitlimit von %s je Paket erreicht nach %d Versuchen; zuletzt: %s",
				e.PackageTimeout, attempt, res.Detail), 300)
			return
		}
		e.Log.Info("Versuch wird wiederholt", "paket", id, "versuch", attempt, "fehler", res.Error, "warte", wait)
		report(ctx, protocol.Progress{Kind: protocol.ProgressPkgRetry, Package: id, Name: res.Name, Attempt: attempt,
			MaxAttempts: e.Retries + 1, Error: res.Error, WaitSeconds: int(wait.Seconds())})
		if err := e.Sleep(ctx, wait); err != nil {
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeInterrupted
			return
		}
	}
}

// attempt führt einen Versuch aus, trägt das Ergebnis in res ein und
// bewertet es.
func (e *Engine) attempt(ctx context.Context, id string, n int, timeout time.Duration, res *protocol.PackageResult, first **string) verdict {
	r, err := e.Scripts.Run(ctx, ps.Upgrade, map[string]any{"id": id, "attempt": n}, timeout)
	if err != nil {
		res.Attempts = n
		res.Status, res.InstallerErrorCode, res.HResult, res.RebootRequired = "", 0, 0, false
		res.Detail = clip(err.Error(), 300)
		switch {
		case errors.Is(err, runner.ErrTimeout):
			// Der Prozessbaum samt Installer ist beendet. Ein weiterer Versuch
			// hätte kein Zeitbudget mehr.
			res.Outcome, res.Error = protocol.OutcomeTimeout, protocol.ErrCodeTimeout
			return vFinal
		case errors.Is(err, runner.ErrIntegrity):
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeIntegrity
			return vFinal
		default:
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeScript
			if r.Stderr != "" {
				res.Detail = clip(res.Detail+" | "+lastLine(r.Stderr), 300)
			}
			return vRetry
		}
	}
	var out attemptOut
	if err := json.Unmarshal(r.Data, &out); err != nil {
		res.Attempts = n
		res.Outcome, res.Error, res.Detail = protocol.OutcomeFailed, protocol.ErrCodeScript, "Ausgabe unlesbar: "+clip(err.Error(), 200)
		return vRetry
	}
	return evaluate(out, n, res, first)
}

// evaluate bewertet einen Versuch. Erfolg heißt: Die installierte Version hat
// sich gegenüber dem ersten Versuch sicher geändert und winget meldet kein
// Update mehr. Den Statuscode des Installers allein glaubt WinFleet nicht.
func evaluate(out attemptOut, n int, res *protocol.PackageResult, first **string) verdict {
	switch {
	case out.Matches == 0 && *first == nil:
		res.Outcome = protocol.OutcomeNotInstalled
		return vFinal
	case out.Matches == 0:
		res.Outcome, res.Detail = protocol.OutcomeMissingAfter, "Paket nach einem früheren Versuch nicht mehr installiert"
		return vFinal
	case out.Matches > 1 || out.Before == nil:
		res.Outcome = protocol.OutcomeAmbiguous
		res.Detail = fmt.Sprintf("%d installierte Einträge mit dieser ID", out.Matches)
		return vFinal
	case str(out.Before.Source) != protocol.SourceWinget:
		res.Outcome = protocol.OutcomeNotWinget
		return vFinal
	}
	if *first == nil {
		v := str(out.Before.InstalledVersion)
		*first = &v
		res.FromVersion = v
	}
	if res.Name == "" {
		res.Name = protocol.CleanField(str(out.Before.Name))
	}
	res.ToVersion = str(out.Before.InstalledVersion)
	if installerType(out.Before.InstallerType) == protocol.InstallerMSIX && out.Before.UpdateAvailable && !out.Attempted {
		res.Outcome, res.Error, res.Detail = protocol.OutcomeNotUpdatable, "", msixDetail
		return vFinal
	}
	if !out.Attempted {
		// winget meldet kein Update. Im ersten Versuch: nichts zu tun. Nach
		// einem früheren Versuch: Hat sich die Version geändert, war er
		// erfolgreich.
		return judge(**first, *out.Before, nil, nil, res)
	}
	res.Attempts = n
	if out.AfterMatches > 1 {
		res.Outcome = protocol.OutcomeAmbiguous
		res.Detail = fmt.Sprintf("nach dem Versuch %d installierte Einträge mit dieser ID", out.AfterMatches)
		recordInstall(out, res)
		return vFinal
	}
	if out.AfterMatches == 0 || out.After == nil {
		res.Outcome = protocol.OutcomeMissingAfter
		res.Detail = "Paket nach dem Upgrade-Versuch nicht mehr installiert"
		res.ToVersion = ""
		recordInstall(out, res)
		return vFinal
	}
	res.ToVersion = str(out.After.InstalledVersion)
	return judge(**first, *out.After, out.Install, out.Exception, res)
}

func recordInstall(out attemptOut, res *protocol.PackageResult) {
	res.Status, res.InstallerErrorCode, res.HResult, res.RebootRequired, res.Detail = "", 0, 0, false, ""
	if out.Install != nil {
		res.Status = out.Install.Status
		res.InstallerErrorCode = out.Install.InstallerErrorCode
		res.HResult = out.Install.ExtendedHResult
		res.RebootRequired = out.Install.RebootRequired
		res.Detail = clip(out.Install.ExtendedMessage, 300)
	}
	if out.Exception != nil {
		res.HResult = out.Exception.HResult
		res.Detail = clip(out.Exception.Type+": "+out.Exception.Message, 300)
	}
}

func judge(firstVersion string, now pkgState, inst *installOut, exc *exceptionOut, res *protocol.PackageResult) verdict {
	recordInstall(attemptOut{Install: inst, Exception: exc}, res)
	same, certain := SameVersion(firstVersion, str(now.InstalledVersion))
	attempted := inst != nil || exc != nil
	switch {
	case !certain && attempted && !now.UpdateAvailable && realVersion(str(now.InstalledVersion)):
		// Schreibweisen wie "ad 9.8.0", "v2.0.0" oder "17.11-1" lassen sich
		// nicht sicher vergleichen. Hat ein Installer es versucht, ist danach
		// eine echte, andere Version da und meldet winget kein Update mehr,
		// ist das Paket aktuell (Pilot 2026-12-19: PostgreSQL, TortoiseSVN,
		// AnyDesk, MakeMKV).
		res.Outcome, res.Error = protocol.OutcomeUpgraded, ""
		res.Detail = clip(joinNote(res.Detail, fmt.Sprintf("Versionen %q und %q nicht sicher vergleichbar, winget meldet kein Update mehr",
			firstVersion, str(now.InstalledVersion))), 300)
		return vSuccess
	case !certain:
		res.Outcome, res.Error = protocol.OutcomeUnclear, ""
		res.Detail = clip(fmt.Sprintf("Versionen %q und %q nicht sicher vergleichbar", firstVersion, str(now.InstalledVersion)), 300)
		return vFinal
	case !same && !now.UpdateAvailable:
		res.Outcome, res.Error = protocol.OutcomeUpgraded, ""
		return vSuccess
	case !same:
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeStillOutdated
		return vRetry
	case !attempted && !now.UpdateAvailable:
		res.Outcome, res.Error = protocol.OutcomeUpToDate, ""
		return vSuccess
	case !attempted:
		// Kein Versuch, aber Update offen: kann nicht vorkommen, weil das
		// Skript dann einen Versuch macht.
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeScript
		return vFinal
	case exc != nil:
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeException
		return vRetry
	case inst.Status == "Ok" && inst.RebootRequired:
		res.Outcome, res.Error = protocol.OutcomeRebootRequired, ""
		return vSuccess
	case inst.Status == "Ok":
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeNotApplied
		return vRetry
	case permanentStatus[inst.Status]:
		res.Outcome, res.Error = protocol.OutcomeFailed, snake(inst.Status)
		return vFinal
	default:
		res.Outcome, res.Error = protocol.OutcomeFailed, snake(inst.Status)
		return vRetry
	}
}

// realVersion meldet, ob v eine echte Versionsangabe ist: nicht leer, nicht
// "Unknown" und keine Spanne wie "< 1.15" oder "> 1.8.10", die winget nennt,
// wenn es die Version nicht kennt.
func realVersion(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && !strings.EqualFold(v, "unknown") && !strings.HasPrefix(v, "<") && !strings.HasPrefix(v, ">")
}

// snake macht aus InstallError den Code install_error. Leere oder seltsame
// Werte werden zu install_failed, damit der Code gültig bleibt.
func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			return "install_failed"
		}
	}
	if b.Len() == 0 || b.Len() > 64 {
		return "install_failed"
	}
	return b.String()
}

// UpgradeAll aktualisiert alle Pakete aus winget mit verfügbarem Update.
func (e *Engine) UpgradeAll(ctx context.Context, inv protocol.Inventory) []protocol.PackageResult {
	out := []protocol.PackageResult{}
	up, no := split(inv)
	total := len(up) + len(no)
	// Erst die ganze Liste melden, damit die Live-Ansicht zeigt, was noch
	// offen ist; danach Paket für Paket.
	for i, p := range append(append([]protocol.InventoryPackage{}, up...), no...) {
		report(ctx, protocol.Progress{Kind: protocol.ProgressPkgQueued, Package: p.ID, Name: p.Name, From: p.InstalledVersion,
			To: p.AvailableVersion, Index: i + 1, Total: total})
	}
	for i, p := range up {
		if ctx.Err() != nil {
			break
		}
		e.Log.Info("Upgrade startet", "paket", p.ID, "von", p.InstalledVersion, "auf", p.AvailableVersion)
		report(ctx, protocol.Progress{Kind: protocol.ProgressPkgStart, Package: p.ID, Name: p.Name, From: p.InstalledVersion,
			To: p.AvailableVersion, Attempt: 1, MaxAttempts: e.Retries + 1, Index: i + 1, Total: total})
		r := e.Upgrade(ctx, p.ID, p.Name)
		e.Log.Info("Upgrade beendet", "paket", p.ID, "ergebnis", r.Outcome, "fehler", r.Error, "versuche", r.Attempts,
			"status", r.Status, "installer", r.InstallerErrorCode, "version", r.ToVersion)
		if e.autoReinstall(ctx, r) {
			// Freigeschaltetes Paket (E13): Uninstall-Install mit
			// Wiederherstellungsversuch.
			e.Log.Info("Upgrade gescheitert, Uninstall-Install ist freigegeben", "paket", p.ID, "fehler", r.Error)
			rr := e.Reinstall(ctx, p.ID, r.Name)
			rr.Attempts += r.Attempts
			rr.Detail = clip(joinNote(fmt.Sprintf("Upgrade gescheitert (%s), danach automatisch Uninstall-Install", describeShort(r)), rr.Detail), 300)
			r = rr
		}
		reportDone(ctx, r, i+1, total)
		out = append(out, r)
	}
	// MSIX-Pakete gar nicht erst versuchen, aber im Ergebnis zeigen.
	for i, p := range no {
		e.Log.Info("Upgrade übersprungen, MSIX als SYSTEM nicht aktualisierbar", "paket", p.ID, "von", p.InstalledVersion, "auf", p.AvailableVersion)
		r := notUpdatable(p)
		reportDone(ctx, r, len(up)+i+1, total)
		out = append(out, r)
	}
	return out
}

// Fortschritt

type reporterKey struct{}

// Reporter nimmt Fortschrittsmeldungen entgegen. Er darf nicht blockieren;
// CommandID, Seq und At ergänzt er selbst.
type Reporter func(protocol.Progress)

// WithReporter hängt einen Reporter an den Kontext.
func WithReporter(ctx context.Context, r Reporter) context.Context {
	return context.WithValue(ctx, reporterKey{}, r)
}

func report(ctx context.Context, p protocol.Progress) {
	if r, ok := ctx.Value(reporterKey{}).(Reporter); ok && r != nil {
		r(p)
	}
}

// Report schickt eine Meldung an den Reporter im Kontext, falls vorhanden.
func Report(ctx context.Context, p protocol.Progress) { report(ctx, p) }

// reportDone meldet ein fertiges Paket als Nummer index von total.
func reportDone(ctx context.Context, r protocol.PackageResult, index, total int) {
	report(ctx, protocol.Progress{Kind: protocol.ProgressPkgDone, Package: r.ID, Name: r.Name, From: r.FromVersion,
		To: r.ToVersion, Attempt: r.Attempts, Outcome: r.Outcome, Error: r.Error, Detail: clip(r.Detail, 200),
		Index: index, Total: total})
}

// RunError ist ein Fehler des Runners mit dem Ende von stderr.
type RunError struct {
	Err    error
	Stderr string
}

func (e *RunError) Error() string { return e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}
