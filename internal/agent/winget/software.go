package winget

// Software-Aufträge (M7, E13, E17): Suche in der Quelle winget, Installation,
// Entfernen und Uninstall-Install mit Wiederherstellungsversuch.
//
// Wie beim Upgrade macht jedes Skript genau einen Schritt. Wiederholungen,
// Zeitlimits und die Bewertung liegen hier. Den Statuscodes des Installers
// glaubt WinFleet nicht allein: Ob ein Paket installiert oder entfernt ist,
// entscheidet die Liste von Get-WinGetPackage nach dem Versuch.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// DefaultSearchTimeout begrenzt eine Suche. Die Oberfläche wartet darauf.
const DefaultSearchTimeout = 3 * time.Minute

var reVersionArg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)

// ValidVersionArg meldet, ob v als Version an Install-WinGetPackage gehen
// darf. Versionen wie "ad 9.8.0" oder "> 1.8.10" gehören nicht dazu; mit
// ihnen beginnt Uninstall-Install nicht. Gleiche Regel wie
// Assert-WinFleetVersion.
func ValidVersionArg(v string) bool {
	return reVersionArg.MatchString(v) && !strings.Contains(v, "..")
}

// Befehl im Kontext, für das Protokoll von Uninstall-Install.

type commandKey struct{}

// WithCommand hängt die Befehls-ID an den Kontext.
func WithCommand(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, commandKey{}, id)
}

func commandFrom(ctx context.Context) string {
	id, _ := ctx.Value(commandKey{}).(string)
	return id
}

// Suche

type searchOut struct {
	Hits []struct {
		ID      *string `json:"id"`
		Name    *string `json:"name"`
		Version *string `json:"version"`
	} `json:"hits"`
}

// Search sucht in der Quelle winget. Treffer mit unzulässiger ID fallen
// heraus, weil für sie kein Auftrag gebaut werden dürfte.
func (e *Engine) Search(ctx context.Context, query string) (protocol.SearchData, error) {
	if err := (protocol.SearchParams{Query: query}).Validate(); err != nil {
		return protocol.SearchData{}, err
	}
	timeout := e.SearchTimeout
	if timeout <= 0 {
		timeout = DefaultSearchTimeout
	}
	res, err := e.Scripts.Run(ctx, ps.Search, map[string]any{"query": query, "count": protocol.MaxSearchHits + 1}, timeout)
	if err != nil {
		return protocol.SearchData{}, &RunError{Err: err, Stderr: res.Stderr}
	}
	return ParseSearch(query, res.Data)
}

// ParseSearch wertet die Ausgabe von search.ps1 aus.
func ParseSearch(query string, data []byte) (protocol.SearchData, error) {
	var out searchOut
	if err := json.Unmarshal(data, &out); err != nil {
		return protocol.SearchData{}, fmt.Errorf("Suchergebnis unlesbar: %w", err)
	}
	d := protocol.SearchData{Query: query, Hits: []protocol.SearchHit{}}
	seen := map[string]bool{}
	for _, h := range out.Hits {
		id := protocol.CleanField(str(h.ID))
		if !protocol.ValidPackageID(id) || seen[strings.ToLower(id)] {
			continue
		}
		if len(d.Hits) == protocol.MaxSearchHits {
			d.Truncated = true
			break
		}
		seen[strings.ToLower(id)] = true
		d.Hits = append(d.Hits, protocol.SearchHit{ID: id, Name: clip(protocol.CleanField(str(h.Name)), 200),
			Version: clip(protocol.CleanField(str(h.Version)), 64)})
	}
	return d, nil
}

// Gemeinsame Auswertung eines Skriptaufrufs

// runAttempt führt ein Skript für einen Versuch aus. Bei einem Fehler des
// Runners trägt es das Ergebnis ein und liefert ok=false mit der Bewertung.
func (e *Engine) runAttempt(ctx context.Context, script string, params map[string]any, n int, timeout time.Duration,
	res *protocol.PackageResult) (attemptOut, verdict, bool) {
	var out attemptOut
	r, err := e.Scripts.Run(ctx, script, params, timeout)
	if err != nil {
		res.Attempts = n
		res.Status, res.InstallerErrorCode, res.HResult, res.RebootRequired = "", 0, 0, false
		res.Detail = clip(err.Error(), 300)
		switch {
		case errors.Is(err, runner.ErrTimeout):
			res.Outcome, res.Error = protocol.OutcomeTimeout, protocol.ErrCodeTimeout
			return out, vFinal, false
		case errors.Is(err, runner.ErrIntegrity):
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeIntegrity
			return out, vFinal, false
		default:
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeScript
			if r.Stderr != "" {
				res.Detail = clip(res.Detail+" | "+lastLine(r.Stderr), 300)
			}
			return out, vRetry, false
		}
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		res.Attempts = n
		res.Outcome, res.Error, res.Detail = protocol.OutcomeFailed, protocol.ErrCodeScript, "Ausgabe unlesbar: "+clip(err.Error(), 200)
		return out, vRetry, false
	}
	return out, vSuccess, true
}

// failedAttempt bewertet einen Versuch, nach dem das Paket nicht im
// gewünschten Zustand ist. notApplied ist der Code, wenn der Installer
// trotzdem Erfolg meldet.
func failedAttempt(out attemptOut, res *protocol.PackageResult, notApplied string) verdict {
	res.Outcome = protocol.OutcomeFailed
	switch {
	case out.Exception != nil:
		res.Error = protocol.ErrCodeException
		return vRetry
	case out.Install == nil:
		res.Error = protocol.ErrCodeScript
		return vRetry
	case out.Install.Status == "Ok":
		res.Error = notApplied
		return vRetry
	case permanentStatus[out.Install.Status]:
		res.Error = snake(out.Install.Status)
		return vFinal
	default:
		res.Error = snake(out.Install.Status)
		return vRetry
	}
}

func fillName(res *protocol.PackageResult, p *pkgState) {
	if res.Name == "" && p != nil {
		res.Name = protocol.CleanField(str(p.Name))
	}
}

// Installation

// Install installiert ein Paket maschinenweit aus der Quelle winget, mit
// bis zu Retries Wiederholungen. version leer heißt: neueste Version. Ist
// das Paket schon installiert, geschieht nichts (already_installed).
func (e *Engine) Install(ctx context.Context, id, version string) protocol.PackageResult {
	res := protocol.PackageResult{ID: id}
	if !protocol.ValidPackageID(id) || (version != "" && !ValidVersionArg(version)) {
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeInvalidParams
		return res
	}
	tried := false
	e.withRetries(ctx, &res, func(n int, timeout time.Duration) verdict {
		out, v, ok := e.runAttempt(ctx, ps.Install, map[string]any{"id": id, "version": version, "attempt": n}, n, timeout, &res)
		if !ok {
			return v
		}
		return evaluateInstall(out, n, &res, &tried)
	})
	return res
}

func evaluateInstall(out attemptOut, n int, res *protocol.PackageResult, tried *bool) verdict {
	if !out.Attempted {
		if out.Matches == 0 {
			// Das Skript installiert immer, wenn nichts installiert ist.
			res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeScript
			return vFinal
		}
		fillName(res, out.Before)
		if out.Before != nil {
			res.ToVersion = str(out.Before.InstalledVersion)
		}
		if *tried {
			// Ein früherer Versuch hat das Paket doch installiert.
			res.Outcome, res.Error = protocol.OutcomeInstalled, ""
			return vSuccess
		}
		res.Outcome, res.Error, res.FromVersion = protocol.OutcomeAlreadyInstalled, "", res.ToVersion
		return vSuccess
	}
	*tried = true
	res.Attempts = n
	recordInstall(out, res)
	switch {
	case out.AfterMatches == 1 && out.After != nil:
		fillName(res, out.After)
		res.Outcome, res.Error, res.ToVersion = protocol.OutcomeInstalled, "", str(out.After.InstalledVersion)
		return vSuccess
	case out.AfterMatches > 1:
		res.Outcome, res.Error = protocol.OutcomeAmbiguous, ""
		res.Detail = fmt.Sprintf("nach der Installation %d Einträge mit dieser ID", out.AfterMatches)
		return vFinal
	case out.Install != nil && out.Install.Status == "Ok" && out.Install.RebootRequired:
		// Manche Installer tragen sich erst nach dem Neustart ein.
		res.Outcome, res.Error = protocol.OutcomeRebootRequired, ""
		return vSuccess
	}
	return failedAttempt(out, res, protocol.ErrCodeNotInstalledYet)
}

// Entfernen

// Uninstall entfernt ein Paket, aber nur einen einzelnen Eintrag aus der
// Quelle winget (E17: Entfernen nur für von winget erkannte Pakete).
func (e *Engine) Uninstall(ctx context.Context, id string) protocol.PackageResult {
	res := protocol.PackageResult{ID: id}
	if !protocol.ValidPackageID(id) {
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeInvalidParams
		return res
	}
	tried := false
	e.withRetries(ctx, &res, func(n int, timeout time.Duration) verdict {
		out, v, ok := e.runAttempt(ctx, ps.Uninstall, map[string]any{"id": id, "attempt": n}, n, timeout, &res)
		if !ok {
			return v
		}
		return evaluateUninstall(out, n, &res, &tried)
	})
	return res
}

func evaluateUninstall(out attemptOut, n int, res *protocol.PackageResult, tried *bool) verdict {
	if !out.Attempted {
		switch {
		case out.Matches == 0 && *tried:
			res.Outcome, res.Error, res.ToVersion = protocol.OutcomeUninstalled, "", ""
			return vSuccess
		case out.Matches == 0:
			res.Outcome, res.Error = protocol.OutcomeNotInstalled, ""
			return vFinal
		case out.Matches > 1 || out.Before == nil:
			res.Outcome, res.Error = protocol.OutcomeAmbiguous, ""
			res.Detail = fmt.Sprintf("%d installierte Einträge mit dieser ID", out.Matches)
			return vFinal
		}
		fillName(res, out.Before)
		res.FromVersion = str(out.Before.InstalledVersion)
		res.Outcome, res.Error = protocol.OutcomeNotWinget, ""
		return vFinal
	}
	if !*tried && out.Before != nil {
		res.FromVersion = str(out.Before.InstalledVersion)
	}
	fillName(res, out.Before)
	*tried = true
	res.Attempts = n
	recordInstall(out, res)
	if out.AfterMatches == 0 {
		res.Outcome, res.Error, res.ToVersion = protocol.OutcomeUninstalled, "", ""
		return vSuccess
	}
	if out.After != nil {
		res.ToVersion = str(out.After.InstalledVersion)
	}
	if out.Install != nil && out.Install.Status == "Ok" && out.Install.RebootRequired {
		res.Outcome, res.Error = protocol.OutcomeRebootRequired, ""
		return vSuccess
	}
	return failedAttempt(out, res, protocol.ErrCodeStillInstalled)
}

// Uninstall-Install

// ReinstallState ist der gespeicherte Stand von Uninstall-Install. Er liegt
// vor jedem Schritt auf der Platte, damit ein Neustart mittendrin erkennbar
// bleibt.
type ReinstallState struct {
	CommandID string    `json:"command_id"`
	Package   string    `json:"package"`
	Name      string    `json:"name,omitempty"`
	Step      string    `json:"step"`
	From      string    `json:"from"`
	Target    string    `json:"target"`
	Restore   string    `json:"restore"`
	At        time.Time `json:"at"`
}

// Journal speichert den Stand von Uninstall-Install (state\reinstall.json).
type Journal struct{ Path string }

// Save schreibt den Stand atomar.
func (j *Journal) Save(st ReinstallState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := j.Path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, j.Path)
}

// Load liest den Stand; nil, wenn keiner gespeichert ist.
func (j *Journal) Load() (*ReinstallState, error) {
	b, err := os.ReadFile(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st ReinstallState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s unlesbar: %w", j.Path, err)
	}
	return &st, nil
}

// Clear entfernt den Stand.
func (j *Journal) Clear() error {
	err := os.Remove(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type versionsOut struct {
	Matches   int       `json:"matches"`
	Before    *pkgState `json:"before"`
	Found     int       `json:"found"`
	Available []string  `json:"available"`
}

// planReinstall wählt Zielversion (die neueste) und die Version für die
// Wiederherstellung: die installierte, wenn die Quelle sie noch anbietet,
// sonst die Zielversion. Ohne Installer gäbe es keinen Rückweg; dann
// beginnt Uninstall-Install nicht.
func planReinstall(installed string, available []string) (target, restore, note string, err error) {
	var list []string
	for _, v := range available {
		if v = protocol.CleanField(v); v != "" {
			list = append(list, v)
		}
	}
	if len(list) == 0 {
		return "", "", "", errors.New("die Quelle winget bietet keine Version an")
	}
	target = list[0]
	if !ValidVersionArg(target) {
		return "", "", "", fmt.Errorf("die neueste Version %q lässt sich nicht sicher übergeben", clip(target, 40))
	}
	for _, v := range list {
		if same, certain := SameVersion(installed, v); certain && same && ValidVersionArg(v) {
			return target, v, "", nil
		}
	}
	return target, target, fmt.Sprintf("Version %s ist nicht mehr in der Quelle; Wiederherstellung mit %s", clip(installed, 40), target), nil
}

func (e *Engine) journal(ctx context.Context, st *ReinstallState, step string) error {
	st.Step, st.At = step, e.Now().UTC()
	report(ctx, protocol.Progress{Kind: protocol.ProgressPkgStep, Package: st.Package, Name: st.Name, Outcome: step,
		Detail: stepText[step], From: st.From, To: st.Target})
	if e.Journal == nil {
		return nil
	}
	return e.Journal.Save(*st)
}

var stepText = map[string]string{
	protocol.StepUninstall: "Uninstall-Install: entfernen",
	protocol.StepInstall:   "Uninstall-Install: neu installieren",
	protocol.StepRestore:   "Uninstall-Install: alte Version wiederherstellen",
}

// Reinstall entfernt ein Paket und installiert es neu (E13). Scheitert die
// Neuinstallation, versucht es die vorher installierte Version
// wiederherzustellen. Ergebnis: reinstalled, restored_old_version oder
// missing_after_failure; davor abgebrochen mit failed und Step check oder
// uninstall, dann ist nichts verloren.
func (e *Engine) Reinstall(ctx context.Context, id, name string) protocol.PackageResult {
	res := protocol.PackageResult{ID: id, Name: name, Step: protocol.StepCheck}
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

	// 1. Stand und verfügbare Versionen
	r, err := e.Scripts.Run(ctx, ps.Versions, map[string]any{"id": id}, e.InventoryLimit)
	if err != nil {
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeScript
		switch {
		case errors.Is(err, runner.ErrTimeout):
			res.Outcome, res.Error = protocol.OutcomeTimeout, protocol.ErrCodeTimeout
		case errors.Is(err, runner.ErrIntegrity):
			res.Error = protocol.ErrCodeIntegrity
		case ctx.Err() != nil:
			res.Error = protocol.ErrCodeInterrupted
		}
		res.Detail = clip("Nicht begonnen: "+err.Error()+stderrTail(r.Stderr), 300)
		return res
	}
	var vo versionsOut
	if err := json.Unmarshal(r.Data, &vo); err != nil {
		res.Outcome, res.Error, res.Detail = protocol.OutcomeFailed, protocol.ErrCodeScript, "Nicht begonnen: Ausgabe unlesbar"
		return res
	}
	switch {
	case vo.Matches == 0:
		res.Outcome = protocol.OutcomeNotInstalled
		return res
	case vo.Matches > 1 || vo.Before == nil:
		res.Outcome, res.Detail = protocol.OutcomeAmbiguous, fmt.Sprintf("%d installierte Einträge mit dieser ID", vo.Matches)
		return res
	}
	fillName(&res, vo.Before)
	res.FromVersion = str(vo.Before.InstalledVersion)
	switch {
	case str(vo.Before.Source) != protocol.SourceWinget:
		res.Outcome = protocol.OutcomeNotWinget
		return res
	case installerType(vo.Before.InstallerType) == protocol.InstallerMSIX:
		res.Outcome, res.Detail = protocol.OutcomeNotUpdatable, "MSIX-Paket: Uninstall-Install ist als SYSTEM nicht möglich"
		return res
	case vo.Found != 1:
		res.Outcome, res.Error = protocol.OutcomeFailed, protocol.ErrCodeNotFound
		res.Detail = "Nicht begonnen: Paket nicht eindeutig in der Quelle winget"
		return res
	}
	target, restore, note, err := planReinstall(res.FromVersion, vo.Available)
	if err != nil {
		res.Outcome, res.Error, res.Detail = protocol.OutcomeFailed, protocol.ErrCodeNoRestoreVersion, "Nicht begonnen: "+err.Error()
		return res
	}
	res.RestoreVersion = restore
	st := ReinstallState{CommandID: commandFrom(ctx), Package: id, Name: res.Name, From: res.FromVersion, Target: target, Restore: restore}
	if err := e.journal(ctx, &st, protocol.StepUninstall); err != nil {
		res.Outcome, res.Error, res.Detail = protocol.OutcomeFailed, "internal", "Nicht begonnen: Stand nicht speicherbar: "+clip(err.Error(), 200)
		return res
	}
	e.Log.Info("Uninstall-Install beginnt", "paket", id, "von", res.FromVersion, "ziel", target, "rückweg", restore)
	finish := func() protocol.PackageResult {
		if ctx.Err() != nil {
			// Der Dienst endet mitten im Ablauf. Der Stand bleibt liegen,
			// damit der nächste Start ihn melden kann.
			res.Outcome, res.Error = protocol.OutcomeUnclear, protocol.ErrCodeInterrupted
			res.Detail = clip("Uninstall-Install im Schritt „"+stepName[res.Step]+"“ unterbrochen; das Programm kann fehlen", 300)
			return res
		}
		if e.Journal != nil {
			if err := e.Journal.Clear(); err != nil {
				e.Log.Warn("Stand von Uninstall-Install nicht gelöscht", "err", err)
			}
		}
		e.Log.Info("Uninstall-Install beendet", "paket", id, "ergebnis", res.Outcome, "schritt", res.Step, "fehler", res.Error)
		return res
	}

	// 2. Entfernen
	res.Step = protocol.StepUninstall
	u := e.Uninstall(ctx, id)
	res.Attempts = u.Attempts
	if u.Outcome != protocol.OutcomeUninstalled {
		copyCodes(&res, u)
		res.Outcome, res.Error = protocol.OutcomeFailed, u.Error
		if res.Error == "" {
			res.Error = u.Outcome
		}
		res.ToVersion = res.FromVersion
		res.Detail = clip("Entfernen gescheitert, das Programm ist weiter installiert: "+describeShort(u), 300)
		if u.Outcome == protocol.OutcomeRebootRequired {
			res.Detail = "Entfernen wird erst nach einem Neustart wirksam; Neuinstallation nicht begonnen"
		}
		return finish()
	}

	// 3. Neu installieren
	if err := e.journal(ctx, &st, protocol.StepInstall); err != nil {
		e.Log.Warn("Stand von Uninstall-Install nicht gespeichert", "schritt", protocol.StepInstall, "err", err)
	}
	res.Step = protocol.StepInstall
	in := e.Install(ctx, id, target)
	res.Attempts += in.Attempts
	if ok, d := installedNow(in); ok {
		copyCodes(&res, in)
		res.Outcome, res.Error, res.ToVersion = protocol.OutcomeReinstalled, "", in.ToVersion
		res.Detail = joinNote(note, d)
		return finish()
	}
	if ctx.Err() != nil {
		return finish()
	}
	firstErr := describeShort(in)
	installErr := in.Error
	if installErr == "" {
		installErr = in.Outcome
	}

	// 4. Wiederherstellen
	if err := e.journal(ctx, &st, protocol.StepRestore); err != nil {
		e.Log.Warn("Stand von Uninstall-Install nicht gespeichert", "schritt", protocol.StepRestore, "err", err)
	}
	res.Step = protocol.StepRestore
	rs := e.Install(ctx, id, restore)
	res.Attempts += rs.Attempts
	if ok, d := installedNow(rs); ok {
		copyCodes(&res, rs)
		res.ToVersion = rs.ToVersion
		if restore == target {
			// Die alte Version gibt es nicht mehr; der Rückweg war ein
			// weiterer Versuch mit der neuen, und der ist gelungen.
			res.Outcome, res.Error = protocol.OutcomeReinstalled, ""
			res.Detail = joinNote(note, "erst im Wiederherstellungsversuch gelungen; zuvor: "+firstErr, d)
			return finish()
		}
		res.Outcome, res.Error = protocol.OutcomeRestored, installErr
		res.Detail = clip(joinNote(fmt.Sprintf("Neuinstallation von %s gescheitert (%s), Version %s wiederhergestellt", target, firstErr, restore), d), 300)
		return finish()
	}
	if ctx.Err() != nil {
		return finish()
	}
	copyCodes(&res, rs)
	res.Outcome, res.ToVersion = protocol.OutcomeMissingAfterFailure, ""
	res.Error = rs.Error
	if res.Error == "" {
		res.Error = installErr
	}
	res.Detail = clip(fmt.Sprintf("Entfernt; Neuinstallation von %s (%s) und Wiederherstellung von %s (%s) gescheitert. Das Programm fehlt.",
		target, firstErr, restore, describeShort(rs)), 300)
	return finish()
}

var stepName = map[string]string{
	protocol.StepCheck: "Prüfung", protocol.StepUninstall: "Entfernen",
	protocol.StepInstall: "Neuinstallation", protocol.StepRestore: "Wiederherstellung",
}

// installedNow meldet, ob eine Installation das Paket (wieder) installiert
// hat, und einen Hinweis.
func installedNow(r protocol.PackageResult) (bool, string) {
	switch r.Outcome {
	case protocol.OutcomeInstalled:
		if r.RebootRequired {
			return true, "wirksam nach dem Neustart"
		}
		return true, ""
	case protocol.OutcomeRebootRequired:
		return true, "erscheint erst nach dem Neustart in der Liste"
	}
	return false, ""
}

func copyCodes(dst *protocol.PackageResult, src protocol.PackageResult) {
	dst.Status, dst.InstallerErrorCode, dst.HResult, dst.RebootRequired = src.Status, src.InstallerErrorCode, src.HResult, src.RebootRequired
}

func describeShort(r protocol.PackageResult) string {
	s := r.Outcome
	if r.Error != "" {
		s = r.Error
	}
	if r.Status != "" && r.Status != "Ok" && snake(r.Status) != r.Error {
		s += ", Status " + r.Status
	}
	if r.InstallerErrorCode != 0 {
		s += fmt.Sprintf(", Installer %d", r.InstallerErrorCode)
	}
	return s
}

func joinNote(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

func stderrTail(s string) string {
	if s == "" {
		return ""
	}
	return " | " + lastLine(s)
}

// autoReinstall meldet, ob nach diesem Upgrade-Ergebnis automatisch
// Uninstall-Install laufen soll: nur nach einem echten Fehlschlag und nur
// für einzeln freigeschaltete Pakete (E13). Nach Zeitlimit, Unterbrechung
// oder Manipulation nie, weil der Zustand dann unklar ist.
func (e *Engine) autoReinstall(ctx context.Context, r protocol.PackageResult) bool {
	if e.ReinstallAllowed == nil || ctx.Err() != nil || r.Outcome != protocol.OutcomeFailed {
		return false
	}
	switch r.Error {
	case protocol.ErrCodeInterrupted, protocol.ErrCodeIntegrity, protocol.ErrCodeInvalidParams, protocol.ErrCodeTimeout:
		return false
	}
	return e.ReinstallAllowed(r.ID)
}
