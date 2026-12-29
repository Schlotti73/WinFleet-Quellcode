package protocol

import "time"

// Daten in Result.Data. Der Agent schreibt sie, der Server zeigt sie an und
// baut daraus die Berichte (M4). Felder kommen nur hinzu, nie weg.

// Ergebnis eines Pakets beim Upgrade.
const (
	OutcomeUpgraded       = "upgraded"        // neue Version installiert und kein Update mehr offen
	OutcomeRebootRequired = "reboot_required" // Installer meldet Erfolg, wirksam erst nach dem Neustart
	OutcomeUpToDate       = "up_to_date"      // kein Update verfügbar, nichts getan
	OutcomeExcluded       = "excluded"        // Ausnahme (E16), nichts getan
	OutcomeFailed         = "failed"          // nach allen Versuchen nicht aktualisiert
	OutcomeTimeout        = "timeout"         // Zeitlimit je Paket erreicht, Prozessbaum beendet
	OutcomeUnclear        = "unclear"         // Versionen nicht sicher vergleichbar, Erfolg offen
	OutcomeNotInstalled   = "not_installed"   // Paket-ID unter SYSTEM nicht installiert
	OutcomeNotWinget      = "not_winget"      // installiert, aber nicht aus der Quelle winget
	OutcomeAmbiguous      = "ambiguous"       // ID mehrfach installiert, nichts getan
	OutcomeMissingAfter   = "missing_after"   // nach dem Versuch nicht mehr installiert
	OutcomeNotUpdatable   = "not_updatable"   // MSIX-Paket: winget meldet ein Update, kann es als SYSTEM aber nicht einspielen

	// Windows Update (M6). ID ist die KB-Nummer, sonst "update:" und der
	// Anfang der UpdateID; Name ist der Titel.
	OutcomeInstalled = "installed" // installiert (mit RebootRequired, falls ein Neustart nötig ist)
	OutcomeSkipped   = "skipped"   // nicht im Umfang von E14 oder nicht unbeaufsichtigt installierbar; Grund in Reason

	// Software-Aufträge (M7). winget.install meldet installed oder
	// already_installed, winget.uninstall uninstalled.
	OutcomeAlreadyInstalled = "already_installed" // war schon installiert, nichts getan
	OutcomeUninstalled      = "uninstalled"       // entfernt und nicht mehr in der Liste
	// Uninstall-Install (winget.reinstall, E13). restored_old_version und
	// missing_after_failure sind Fehlschläge; missing_after_failure hebt
	// das Webinterface hervor, weil das Programm danach fehlt.
	OutcomeReinstalled         = "reinstalled"           // entfernt und neu installiert
	OutcomeRestored            = "restored_old_version"  // neue Installation gescheitert, alte Version wiederhergestellt
	OutcomeMissingAfterFailure = "missing_after_failure" // entfernt, Neuinstallation und Wiederherstellung gescheitert
)

// Schritte von Uninstall-Install (PackageResult.Step): wo es endete.
const (
	StepCheck     = "check"     // Prüfung vorab, nichts verändert
	StepUninstall = "uninstall" // Entfernen
	StepInstall   = "install"   // Neuinstallation
	StepRestore   = "restore"   // Wiederherstellung der alten Version
)

// PackageResult beschreibt, was mit einem Paket geschah.
type PackageResult struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Outcome     string `json:"outcome"`
	FromVersion string `json:"from_version,omitempty"`
	ToVersion   string `json:"to_version,omitempty"`
	Attempts    int    `json:"attempts"`
	// Angaben zum letzten Versuch.
	Status             string `json:"status,omitempty"` // Status von PSInstallResult, etwa InstallError
	InstallerErrorCode uint32 `json:"installer_error_code,omitempty"`
	HResult            int32  `json:"hresult,omitempty"`
	RebootRequired     bool   `json:"reboot_required,omitempty"`
	Error              string `json:"error,omitempty"`  // Code wie install_error oder script_error
	Detail             string `json:"detail,omitempty"` // kurzer Text, nicht ausgewertet
	Reason             string `json:"reason,omitempty"` // Grund einer Ausnahme
	// Ab M7: Schritt, in dem Uninstall-Install endete, und die Version,
	// die bei einem Fehlschlag wiederhergestellt werden sollte.
	Step           string `json:"step,omitempty"`
	RestoreVersion string `json:"restore_version,omitempty"`
}

// Succeeded meldet, ob das Paket als erledigt gilt. not_updatable gilt
// weder als erledigt noch als Fehlschlag, siehe Failed.
func (p PackageResult) Succeeded() bool {
	switch p.Outcome {
	case OutcomeUpgraded, OutcomeRebootRequired, OutcomeUpToDate, OutcomeExcluded, OutcomeInstalled,
		OutcomeAlreadyInstalled, OutcomeUninstalled, OutcomeReinstalled:
		return true
	}
	return false
}

// Failed meldet, ob das Paket als Fehlschlag zählt. Ein Paket, das winget
// als SYSTEM grundsätzlich nicht aktualisieren kann (MSIX), und ein Update
// außerhalb des Umfangs von E14 sind Einschränkungen und keine Fehler des
// Laufs.
func (p PackageResult) Failed() bool {
	return !p.Succeeded() && p.Outcome != OutcomeNotUpdatable && p.Outcome != OutcomeSkipped
}

// Ergebnisse der Neustart-Entscheidung (Teil reboot, PartResult.Detail
// beschreibt sie für Menschen; RebootData steht in den Daten).
const (
	RebootNotNeeded    = "not_needed"    // kein Neustart ausstehend
	RebootDone         = "rebooted"      // neu gestartet, Lauf danach fortgesetzt
	RebootPendingState = "pending"       // ausstehend, Grund in Reason
	RebootFailed       = "reboot_failed" // shutdown.exe gescheitert oder Neustart nicht erfolgt
)

// RebootData ist der Zustand der Neustart-Entscheidung eines Laufs.
type RebootData struct {
	State  string `json:"state"`
	Rule   string `json:"rule"`
	Reason string `json:"reason,omitempty"` // etwa user_logged_on, outside_window, rule_never, second_reboot
	Warned bool   `json:"warned,omitempty"` // mit 15 Minuten Vorwarnung
	At     string `json:"at,omitempty"`     // Zeitpunkt des Neustarts, RFC 3339
}

// Missing meldet, ob das Programm nach dem Auftrag fehlt, obwohl es vorher
// installiert war. Das Webinterface zeigt das unter „Braucht
// Aufmerksamkeit“, bis ein Inventar das Paket wieder zeigt.
func (p PackageResult) Missing() bool {
	return p.Outcome == OutcomeMissingAfter || p.Outcome == OutcomeMissingAfterFailure
}

// UpgradeData ist Result.Data von winget.upgrade und ab M7 auch von
// winget.install, winget.uninstall und winget.reinstall.
type UpgradeData struct {
	Package PackageResult `json:"package"`
}

// InventoryScanData ist Result.Data von inventory.scan. Das Inventar selbst
// geht über PathInventory.
type InventoryScanData struct {
	Packages int `json:"packages"`
	Winget   int `json:"winget"`
	Updates  int `json:"updates"`
	// NotUpdatable zählt Pakete mit Update, die winget als SYSTEM nicht
	// einspielen kann (MSIX); sie stecken nicht in Updates.
	NotUpdatable int `json:"not_updatable,omitempty"`
}

// PartResult ist das Ergebnis eines Teils von run.now. Status ist done,
// failed oder skipped.
type PartResult struct {
	Status   string          `json:"status"`
	Error    string          `json:"error,omitempty"`
	Detail   string          `json:"detail,omitempty"`
	Packages []PackageResult `json:"packages,omitempty"`
	// Reboot nur im Teil reboot.
	Reboot *RebootData `json:"reboot,omitempty"`
	// AutoUpdate nur im Teil wu (E19): leer, wenn die automatische
	// Installation von Windows schon abgeschaltet war, sonst
	// AutoUpdateReset oder AutoUpdateFailed.
	AutoUpdate string `json:"auto_update,omitempty"`
}

// Zustand der automatischen Installation von Windows vor dem Teil wu (E19).
const (
	// AutoUpdateReset: Sie war wieder an, der Agent hat sie abgeschaltet.
	AutoUpdateReset = "reset"
	// AutoUpdateFailed: Abschalten gescheitert; der Lauf ging trotzdem weiter.
	AutoUpdateFailed = "failed"
)

// Status eines Teils.
const (
	PartDone    = "done"
	PartFailed  = "failed"
	PartSkipped = "skipped"
)

// RunData ist Result.Data von run.now. Nicht angeforderte Teile fehlen.
type RunData struct {
	Winget *PartResult `json:"winget,omitempty"`
	WU     *PartResult `json:"wu,omitempty"`
	Reboot *PartResult `json:"reboot,omitempty"`
	// Ab M5: Wie der Lauf zustande kam (Zeitplan, nachgeholt, nach
	// Verschiebungen) und ob er im Wartungsfenster lag.
	Schedule *ScheduleInfo `json:"schedule,omitempty"`
}

// ScheduleInfo beschreibt einen geplanten Lauf.
type ScheduleInfo struct {
	Kind      string    `json:"kind"` // window, catch_up oder manual
	Window    time.Time `json:"window,omitzero"`
	InWindow  bool      `json:"in_window"`
	Deferrals int       `json:"deferrals,omitempty"` // Verschiebungen vor diesem Lauf
	ForcedRun bool      `json:"forced_run,omitempty"`
}

// Arten geplanter Läufe.
const (
	RunKindWindow  = "window"
	RunKindCatchUp = "catch_up"
	RunKindManual  = "manual"
)

// WUScanData ist Result.Data von wu.scan: alle gefundenen Updates mit der
// Entscheidung des Filters.
type WUScanData struct {
	Updates       []PackageResult `json:"updates"` // Outcome: "" (würde installiert) oder skipped/excluded
	RebootPending bool            `json:"reboot_pending"`
}

// SearchHit ist ein Treffer der Suche in der Quelle winget.
type SearchHit struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"` // neueste Version im Katalog
}

// MaxSearchHits begrenzt die Treffer einer Suche.
const MaxSearchHits = 50

// SearchData ist Result.Data von winget.search.
type SearchData struct {
	Query     string      `json:"query"`
	Hits      []SearchHit `json:"hits"`
	Truncated bool        `json:"truncated,omitempty"`
}

// Fehlercodes für Pakete und Läufe.
const (
	ErrCodePackageFailed = "package_failed" // mindestens ein Paket nicht erledigt
	ErrCodeNotApplied    = "not_applied"    // Installer meldet Erfolg, Version unverändert
	ErrCodeStillOutdated = "still_outdated" // Version gewechselt, aber weiteres Update offen
	ErrCodeException     = "exception"      // Cmdlet brach mit Ausnahme ab statt Status zu liefern

	// M7
	ErrCodeNotFound         = "not_found"           // Paket-ID in der Quelle winget nicht gefunden
	ErrCodeNoRestoreVersion = "no_restore_version"  // Uninstall-Install nicht begonnen: kein Installer für einen Rückweg
	ErrCodeStillInstalled   = "still_installed"     // Entfernen gemeldet, Paket aber weiter in der Liste
	ErrCodeNotInstalledYet  = "not_installed_after" // Installation gemeldet, Paket aber nicht in der Liste

	// M8: Agent-Update
	ErrCodeNoReleaseKey     = "no_release_key"     // Agent ohne öffentlichen Schlüssel
	ErrCodeReleaseNotFound  = "release_not_found"  // Server kennt die Version nicht
	ErrCodeSignature        = "signature"          // Signatur des Manifests ungültig
	ErrCodeManifest         = "manifest_invalid"   // Manifest gültig signiert, aber unzulässig
	ErrCodeNotNewer         = "not_newer"          // Version nicht höher als die laufende
	ErrCodeBelowMinVersion  = "below_min_version"  // laufende Version unter der Mindestversion
	ErrCodePreviouslyFailed = "previously_failed"  // Version ist hier schon einmal gescheitert
	ErrCodeUpdateInProgress = "update_in_progress" // ein anderes Update ist noch nicht abgeschlossen
	ErrCodeRuntimeMismatch  = "runtime_mismatch"   // Laufzeitpaket passt nicht zum Agent-Manifest
	ErrCodeDownload         = "download_failed"
	ErrCodeSelfCheck        = "selfcheck_failed" // neue Datei meldet etwas anderes als ihr Manifest
	ErrCodeGuardFailed      = "guard_failed"     // Wächter für den Tausch nicht gestartet oder Tausch misslungen
	ErrCodeRolledBack       = "rolled_back"      // neue Version hat den Server nicht erreicht, alte wiederhergestellt

	// E20: Defender
	ErrCodeDefenderMissing      = "defender_missing"       // Defender nicht abfragbar
	ErrCodeDefenderUpdateFailed = "defender_update_failed" // Update der Definitionen gescheitert, HRESULT im Detail
)

// AgentUpdateData ist Result.Data von agent.update.
type AgentUpdateData struct {
	From        string `json:"from"`
	To          string `json:"to"`
	RuntimeFrom string `json:"runtime_from,omitempty"`
	RuntimeTo   string `json:"runtime_to,omitempty"`
	RolledBack  bool   `json:"rolled_back,omitempty"`
}
