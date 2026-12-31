// Package wu ist der Windows-Update-Teil des Agents (M6, E14): Suche und
// Installation über die COM-API in wu-scan.ps1 und wu-install.ps1, der
// Filter hier in Go, damit er mit gespeicherten Update-Listen testbar ist.
//
// Installiert wird nur, was alle Bedingungen erfüllt:
//   - eine Kategorie ist Security Updates, Critical Updates oder Update
//     Rollups (verglichen wird die CategoryID, Namen sind lokalisiert);
//   - keine Kategorie ist Upgrades (Funktionsupdates) oder Drivers;
//   - keine Benutzereingabe nötig, kein optionales Update (BrowseOnly oder
//     DeploymentAction optional);
//   - weder eine KB-Nummer noch die UpdateID ausgenommen.
//
// Im Zweifel nicht: Was keine Bedingung sicher erfüllt, wird als skipped
// mit Grund gemeldet. Defender-Definitionen (Definition Updates) fallen
// nicht unter E14; Defender aktualisiert sie selbst.
package wu

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// CategoryIDs von Windows Update.
const (
	CatSecurity     = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	CatCritical     = "e6cf1350-c01b-414d-a61f-263d14d133b4"
	CatUpdateRollup = "28bc880e-0592-4cbf-8f95-c79b17911d5f"
	CatUpgrades     = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"
	CatDrivers      = "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"
)

// Werte der COM-API, die das Paket auswertet.
const (
	typeDriver       = 2 // UpdateType utDriver
	deployedOptional = 4 // DeploymentAction daOptionalInstallation
)

var allowed = map[string]bool{CatSecurity: true, CatCritical: true, CatUpdateRollup: true}

// Gründe für skipped.
const (
	ReasonUpgrade   = "feature_update" // Funktionsupdate (Upgrades)
	ReasonDriver    = "driver"         // Treiber
	ReasonCategory  = "category"       // keine erlaubte Kategorie
	ReasonUserInput = "user_input"     // verlangt Benutzereingabe
	ReasonOptional  = "optional"       // optionales Update
	ReasonScript    = "rejected_by_script"
)

// Category ist eine Kategorie eines Updates.
type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Update ist ein Eintrag aus wu-scan.ps1.
type Update struct {
	UpdateID            string     `json:"update_id"`
	Revision            int        `json:"revision"`
	Title               string     `json:"title"`
	KBs                 []string   `json:"kbs"`
	Categories          []Category `json:"categories"`
	MsrcSeverity        string     `json:"msrc_severity"`
	IsDownloaded        bool       `json:"is_downloaded"`
	EulaAccepted        bool       `json:"eula_accepted"`
	CanRequestUserInput bool       `json:"can_request_user_input"`
	RebootBehavior      int        `json:"reboot_behavior"`
	BrowseOnly          bool       `json:"browse_only"`
	MaxDownloadSize     float64    `json:"max_download_size"`
	Type                int        `json:"type"`
	DeploymentAction    int        `json:"deployment_action"`
	DriverMaker         string     `json:"driver_maker"`
	DriverModel         string     `json:"driver_model"`
	DriverDate          string     `json:"driver_date"`
}

// traits sind die Merkmale, nach denen Filter und Art entscheiden.
type traits struct{ allowed, upgrade, driver, optional bool }

func (u Update) traits() traits {
	t := traits{driver: u.Type == typeDriver, optional: u.BrowseOnly || u.DeploymentAction == deployedOptional}
	for _, c := range u.Categories {
		id := strings.ToLower(c.ID)
		t.allowed = t.allowed || allowed[id]
		t.upgrade = t.upgrade || id == CatUpgrades
		t.driver = t.driver || id == CatDrivers || strings.EqualFold(c.Type, "Driver")
	}
	return t
}

// Kind ordnet das Update für die Auswahl ein (E48). Leer ist ein normales
// Update; ob es der geplante Lauf installiert, entscheidet weiter Filter.
func (u Update) Kind() string {
	switch t := u.traits(); {
	case t.upgrade:
		return protocol.UpdateFeature
	case t.driver:
		return protocol.UpdateDriver
	case t.optional:
		return protocol.UpdateOptional
	case !t.allowed:
		return protocol.UpdateOther
	}
	return ""
}

// classification ist die Klassifizierung laut Microsoft, etwa "Updates".
// Produktnamen stehen in derselben Liste und zählen nicht.
func (u Update) classification() string {
	for _, c := range u.Categories {
		if strings.EqualFold(c.Type, "UpdateClassification") {
			return c.Name
		}
	}
	return ""
}

// ID ist die Kennung im Ergebnis: die erste gültige KB-Nummer, sonst
// "update:" und der Anfang der UpdateID.
func (u Update) ID() string {
	for _, kb := range u.KBs {
		if protocol.ValidKB(kb) {
			return kb
		}
	}
	id := u.UpdateID
	if len(id) > 8 {
		id = id[:8]
	}
	return "update:" + id
}

func (u Update) categoryNames() string {
	var n []string
	for _, c := range u.Categories {
		n = append(n, c.Name)
	}
	return strings.Join(n, ", ")
}

// ExcludedFunc meldet, ob eine KB-Nummer oder UpdateID (kleingeschrieben)
// ausgenommen ist, und den Grund.
type ExcludedFunc func(target string) (bool, string)

// excluded prüft alle KB-Nummern und die UpdateID. id ist die Kennung fürs
// Ergebnis: die gesperrte KB-Nummer, sonst die des Updates.
func (u Update) excluded(f ExcludedFunc) (id, why string, ok bool) {
	if f == nil {
		return "", "", false
	}
	for _, kb := range u.KBs {
		if ok, why := f(kb); ok {
			return kb, why, true
		}
	}
	if ok, why := f(strings.ToLower(u.UpdateID)); ok {
		return u.ID(), why, true
	}
	return "", "", false
}

// Decision ist die Entscheidung des Filters für ein Update.
type Decision struct {
	Update  Update
	Install bool
	Result  protocol.PackageResult // nur bei Install == false
}

// Filter entscheidet für jedes Update. Es installiert nur, was E14 sicher
// erfüllt.
func Filter(updates []Update, excluded ExcludedFunc) []Decision {
	out := make([]Decision, 0, len(updates))
	for _, u := range updates {
		d := Decision{Update: u}
		skip := func(reason, detail string) {
			d.Result = protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title), Outcome: protocol.OutcomeSkipped,
				Reason: reason, Detail: protocol.CleanField(detail)}
		}
		t := u.traits()
		id, why, blocked := u.excluded(excluded)
		switch {
		case t.upgrade:
			skip(ReasonUpgrade, "Funktionsupdate, nie automatisch")
		case t.driver:
			skip(ReasonDriver, "Treiber, nie automatisch")
		case blocked:
			d.Result = protocol.PackageResult{ID: id, Name: protocol.CleanField(u.Title), Outcome: protocol.OutcomeExcluded, Reason: why}
		case !t.allowed:
			skip(ReasonCategory, "Kategorie nicht im Umfang: "+u.categoryNames())
		case u.CanRequestUserInput:
			skip(ReasonUserInput, "verlangt eine Eingabe, als Dienst nicht beantwortbar")
		case t.optional:
			skip(ReasonOptional, "optionales Update")
		case len(u.UpdateID) != 36:
			skip(ReasonCategory, "UpdateID unlesbar")
		default:
			d.Install = true
		}
		out = append(out, d)
	}
	return out
}

// Scripter führt ein Skript aus (runner.Runner).
type Scripter interface {
	Run(ctx context.Context, script string, params any, timeout time.Duration) (runner.Result, error)
}

// Engine führt Suche und Installation aus.
type Engine struct {
	Scripts        Scripter
	Log            *slog.Logger
	ScanTimeout    time.Duration
	InstallTimeout time.Duration
	DriverTimeout  time.Duration // je Treiber (E48)
	FeatureTimeout time.Duration // Funktionsupdate (E48)
}

// New setzt großzügige Zeitlimits: Eine Suche kann Minuten dauern, eine
// Installation mit Download eines kumulativen Updates deutlich länger.
func New(s Scripter, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{Scripts: s, Log: log, ScanTimeout: 30 * time.Minute, InstallTimeout: 3 * time.Hour,
		DriverTimeout: 20 * time.Minute, FeatureTimeout: 6 * time.Hour}
}

// ScanOut ist die Ausgabe von wu-scan.ps1.
type ScanOut struct {
	ResultCode int   `json:"result_code"`
	HResult    int32 `json:"hresult"`
	// ExtrasHResult ist gesetzt, wenn die Suche nach Treibern und optionalen
	// Updates scheiterte und nur die einfache Suche gilt.
	ExtrasHResult int32    `json:"extras_hresult"`
	Updates       []Update `json:"updates"`
	RebootPending bool     `json:"reboot_pending"`
}

// InstallEntry ist ein Ergebnis aus wu-install.ps1.
type InstallEntry struct {
	UpdateID        string   `json:"update_id"`
	Title           string   `json:"title"`
	KBs             []string `json:"kbs"`
	Skipped         string   `json:"skipped"`
	DownloadCode    int      `json:"download_code"`
	DownloadHResult int32    `json:"download_hresult"`
	InstallCode     int      `json:"install_code"`
	InstallHResult  int32    `json:"install_hresult"`
	RebootRequired  bool     `json:"reboot_required"`
}

// InstallOut ist die Ausgabe von wu-install.ps1.
type InstallOut struct {
	SearchHResult  int32          `json:"search_hresult"`
	Results        []InstallEntry `json:"results"`
	RebootRequired bool           `json:"reboot_required"`
	RebootPending  bool           `json:"reboot_pending"`
}

// RunError trägt einen Fehler des Runners mit dem Ende von stderr.
type RunError struct {
	Err    error
	Stderr string
}

func (e *RunError) Error() string { return e.Err.Error() }
func (e *RunError) Unwrap() error { return e.Err }

// Scan sucht.
func (e *Engine) Scan(ctx context.Context) (ScanOut, error) {
	var out ScanOut
	r, err := e.Scripts.Run(ctx, ps.WUScan, map[string]any{}, e.ScanTimeout)
	if err != nil {
		return out, &RunError{Err: err, Stderr: r.Stderr}
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		return out, fmt.Errorf("Ausgabe der Suche unlesbar: %w", err)
	}
	if out.ExtrasHResult != 0 {
		e.Log.Warn("Suche nach Treibern und optionalen Updates gescheitert", "hresult", hres(out.ExtrasHResult))
	}
	return out, nil
}

// Install lädt und installiert die Updates mit diesen IDs.
func (e *Engine) Install(ctx context.Context, ids []string) (InstallOut, error) {
	return e.install(ctx, map[string]any{"update_ids": ids}, e.InstallTimeout)
}

func (e *Engine) install(ctx context.Context, params map[string]any, timeout time.Duration) (InstallOut, error) {
	var out InstallOut
	r, err := e.Scripts.Run(ctx, ps.WUInstall, params, timeout)
	if err != nil {
		return out, &RunError{Err: err, Stderr: r.Stderr}
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		return out, fmt.Errorf("Ausgabe der Installation unlesbar: %w", err)
	}
	return out, nil
}

// hres formatiert einen HRESULT wie Windows.
func hres(h int32) string { return fmt.Sprintf("0x%08X", uint32(h)) }

// entryResult bewertet ein Ergebnis von wu-install.ps1.
func entryResult(u Update, e InstallEntry) protocol.PackageResult {
	r := protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title), Attempts: 1}
	switch {
	case e.Skipped != "":
		r.Outcome, r.Reason, r.Attempts = protocol.OutcomeSkipped, ReasonScript, 0
		r.Detail = "vom Installationsskript zurückgewiesen: " + protocol.CleanField(e.Skipped)
	case e.DownloadCode != 2 && e.DownloadCode != 3:
		r.Outcome, r.Error, r.HResult = protocol.OutcomeFailed, "download_failed", e.DownloadHResult
		r.Detail = fmt.Sprintf("Download: Ergebniscode %d, HRESULT %s", e.DownloadCode, hres(e.DownloadHResult))
	case e.InstallCode == 2:
		r.Outcome, r.RebootRequired = protocol.OutcomeInstalled, e.RebootRequired
	case e.InstallCode == 3:
		r.Outcome, r.Error, r.HResult, r.RebootRequired = protocol.OutcomeFailed, "succeeded_with_errors", e.InstallHResult, e.RebootRequired
		r.Detail = "mit Fehlern installiert, HRESULT " + hres(e.InstallHResult)
	case e.InstallCode == 5:
		r.Outcome, r.Error, r.HResult = protocol.OutcomeFailed, "aborted", e.InstallHResult
	default:
		r.Outcome, r.Error, r.HResult = protocol.OutcomeFailed, "install_failed", e.InstallHResult
		r.Detail = fmt.Sprintf("Installation: Ergebniscode %d, HRESULT %s", e.InstallCode, hres(e.InstallHResult))
	}
	return r
}

// Progress meldet Fortschritt; darf nicht blockieren.
type Progress func(protocol.Progress)

// PartResult ist das Ergebnis des Teils Windows Update samt Hinweis, ob ein
// Neustart aussteht.
type PartResult struct {
	Part          *protocol.PartResult
	RebootPending bool
	Scan          ScanOut
	Searched      bool // die Suche ist geglückt, Scan gilt
	// AfterReboot sind UpdateIDs angehakter Funktionsupdates, die erst nach
	// einem Neustart beginnen dürfen (E48).
	AfterReboot []string
}

// Run sucht, filtert und installiert. Ein Fehler steht im Teilergebnis.
func (e *Engine) Run(ctx context.Context, excluded ExcludedFunc, report Progress) PartResult {
	if report == nil {
		report = func(protocol.Progress) {}
	}
	res := PartResult{Part: &protocol.PartResult{Status: protocol.PartDone, Packages: []protocol.PackageResult{}}}
	scan, err := e.Scan(ctx)
	if err != nil {
		res.Part.Status, res.Part.Error, res.Part.Detail = protocol.PartFailed, errCode(err), "Suche: "+clip(err.Error(), 300)
		return res
	}
	res.Scan, res.RebootPending = scan, scan.RebootPending
	if scan.HResult != 0 {
		res.Part.Status, res.Part.Error = protocol.PartFailed, "search_failed"
		res.Part.Detail = "Suche gescheitert, HRESULT " + hres(scan.HResult)
		return res
	}
	res.Searched = true
	decisions := Filter(scan.Updates, excluded)
	var ids []string
	byID := map[string]Update{}
	for _, d := range decisions {
		if d.Install {
			ids = append(ids, d.Update.UpdateID)
			byID[d.Update.UpdateID] = d.Update
		} else {
			res.Part.Packages = append(res.Part.Packages, d.Result)
		}
	}
	report(protocol.Progress{Kind: protocol.ProgressInventory, Detail: fmt.Sprintf("Windows Update: %d gefunden, %d zu installieren", len(scan.Updates), len(ids))})
	if len(ids) == 0 {
		res.Part.Detail = summary(res.Part.Packages)
		return res
	}
	// Windows installiert alle Updates in einem Schritt: Alle beginnen
	// zugleich, die Nummern ordnen die späteren pkg_done zu.
	pos := map[string]int{}
	for i, id := range ids {
		u := byID[id]
		pos[id] = i + 1
		report(protocol.Progress{Kind: protocol.ProgressPkgStart, Package: kbOrEmpty(u.ID()), Name: clip(u.Title, 200),
			Index: i + 1, Total: len(ids)})
	}
	e.Log.Info("Windows Update installiert jetzt", "anzahl", len(ids))
	inst, err := e.Install(ctx, ids)
	if err != nil {
		e.Log.Warn("Windows-Update-Installation gescheitert", "err", err)
		res.Part.Status, res.Part.Error, res.Part.Detail = protocol.PartFailed, errCode(err), "Installation: "+clip(err.Error(), 300)
		for _, id := range ids {
			u := byID[id]
			res.Part.Packages = append(res.Part.Packages, protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title),
				Outcome: protocol.OutcomeFailed, Error: res.Part.Error})
		}
		return res
	}
	res.RebootPending = inst.RebootPending || inst.RebootRequired
	if inst.SearchHResult != 0 {
		res.Part.Status, res.Part.Error = protocol.PartFailed, "search_failed"
		res.Part.Detail = "Suche vor der Installation gescheitert, HRESULT " + hres(inst.SearchHResult)
		return res
	}
	seen := map[string]bool{}
	for _, entry := range inst.Results {
		u, ok := byID[strings.ToLower(entry.UpdateID)]
		if !ok {
			continue
		}
		seen[u.UpdateID] = true
		r := entryResult(u, entry)
		res.Part.Packages = append(res.Part.Packages, r)
		report(protocol.Progress{Kind: protocol.ProgressPkgDone, Package: kbOrEmpty(r.ID), Name: clip(u.Title, 200), Outcome: r.Outcome, Error: r.Error,
			Index: pos[u.UpdateID], Total: len(ids)})
	}
	for _, id := range ids {
		if !seen[id] {
			// Zwischen Suche und Installation verschwunden (etwa schon
			// installiert): kein Fehler, aber sichtbar.
			u := byID[id]
			res.Part.Packages = append(res.Part.Packages, protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title),
				Outcome: protocol.OutcomeSkipped, Reason: "gone", Detail: "bei der Installation nicht mehr angeboten"})
		}
	}
	for _, p := range res.Part.Packages {
		if p.Failed() {
			res.Part.Status, res.Part.Error = protocol.PartFailed, protocol.ErrCodePackageFailed
			break
		}
	}
	res.Part.Detail = summary(res.Part.Packages)
	e.Log.Info("Windows-Update-Installation beendet", "ergebnis", res.Part.Detail, "neustart_nötig", res.RebootPending)
	return res
}

func kbOrEmpty(id string) string {
	if protocol.ValidKB(id) {
		return id
	}
	return ""
}

func errCode(err error) string {
	switch {
	case isIntegrity(err):
		return protocol.ErrCodeIntegrity
	case isTimeout(err):
		return protocol.ErrCodeTimeout
	}
	return protocol.ErrCodeScript
}

func summary(list []protocol.PackageResult) string {
	counts := map[string]int{}
	for _, p := range list {
		counts[p.Outcome]++
	}
	if len(list) == 0 {
		return "keine Updates verfügbar"
	}
	var parts []string
	for _, o := range []struct{ k, t string }{{protocol.OutcomeInstalled, "installiert"}, {protocol.OutcomeFailed, "fehlgeschlagen"},
		{protocol.OutcomeExcluded, "ausgenommen"}, {protocol.OutcomeSkipped, "übersprungen"}} {
		if n := counts[o.k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, o.t))
		}
	}
	return fmt.Sprintf("%d Updates: %s", len(list), strings.Join(parts, ", "))
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
