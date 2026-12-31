package tasks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/reboot"
	"github.com/Schlotti73/WinFleet/internal/agent/schedule"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/agent/wu"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// System sind die Eingriffe ins Betriebssystem, die run.now und
// system.reboot brauchen. Tests ersetzen sie.
type System interface {
	RebootPending() (bool, error)
	BootTime() time.Time
	Users() (int, error)
	Shutdown(delaySeconds int, comment string) error
}

// AutoUpdate stellt die Einstellung nach E19 her (autoupdate.Manager).
type AutoUpdate interface {
	Ensure() (changed bool, err error)
}

// resumeState trägt einen Lauf über den Neustart (jobs.Suspend).
type resumeState struct {
	Kind     string           `json:"kind"` // run oder system_reboot
	Data     protocol.RunData `json:"data"`
	BootTime time.Time        `json:"boot_time"`
	RebootAt time.Time        `json:"reboot_at"`
	Rule     string           `json:"rule"`
	Warned   bool             `json:"warned"`
	Rest     []string         `json:"rest,omitempty"` // angehakte Funktionsupdates, die auf den Neustart warten (E48)
}

const (
	resumeRun    = "run"
	resumeReboot = "system_reboot"
)

func (w *Winget) policy() protocol.Policy {
	if w.Policy != nil {
		return w.Policy()
	}
	return protocol.DefaultPolicy()
}

func (w *Winget) resume(ctx context.Context, kind string) *resumeState {
	raw := jobs.ResumeFrom(ctx)
	if raw == nil {
		return nil
	}
	var rs resumeState
	if err := json.Unmarshal(raw, &rs); err != nil || rs.Kind != kind {
		w.Log.Warn("Gespeicherter Stand für die Fortsetzung unbrauchbar", "err", err)
		return &resumeState{Kind: kind}
	}
	return &rs
}

// excludedKB verbindet die Ausnahmen der Policy mit zusätzlichen KB-Nummern
// eines Auftrags (wu.install exclude_kb).
func (w *Winget) excludedKB(extra []string) wu.ExcludedFunc {
	pol := w.policy()
	now := w.Now()
	return func(target string) (bool, string) {
		if slices.Contains(extra, target) {
			return true, "Auftrag"
		}
		kind := protocol.ExclusionKB
		if protocol.ValidUpdateID(target) {
			kind = protocol.ExclusionUpdate
		}
		if ok, e := pol.Excluded(kind, target, now); ok {
			return true, e.Describe()
		}
		return false, ""
	}
}

func (w *Winget) runNow(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.RunNowParams)
	want := map[protocol.Part]bool{}
	for _, part := range p.Parts {
		want[part] = true
	}
	part := func(name protocol.Part, run func() *protocol.PartResult) *protocol.PartResult {
		winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressPartStart, Part: string(name)})
		r := run()
		if r == nil {
			return nil
		}
		winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressPartDone, Part: string(name), Outcome: r.Status, Error: r.Error, Detail: r.Detail})
		return r
	}

	if rs := w.resume(ctx, resumeRun); rs != nil {
		return w.finishRun(w.resumeRun(ctx, want, rs, p.Updates, part))
	}

	var data protocol.RunData
	data.Schedule = w.scheduleInfo(ctx)
	var wuPending bool
	var rest []string
	// Feste Reihenfolge: winget, Windows Update, Neustart-Entscheidung.
	if want[protocol.PartWinget] {
		data.Winget = part(protocol.PartWinget, func() *protocol.PartResult { return w.wingetPart(ctx) })
	}
	if want[protocol.PartWU] {
		data.WU = part(protocol.PartWU, func() *protocol.PartResult {
			res := w.wuPart(ctx, p.Updates)
			wuPending, rest = res.RebootPending, res.AfterReboot
			return res.Part
		})
	}
	if want[protocol.PartReboot] {
		r := part(protocol.PartReboot, func() *protocol.PartResult { return w.rebootPart(ctx, &data, wuPending, rest) })
		if r == nil {
			// Neustart läuft; der Dienst endet, die Warteschlange setzt fort.
			return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeInterrupted, Detail: "Neustart"}
		}
		data.Reboot = r
	}
	return w.finishRun(data)
}

func (w *Winget) finishRun(data protocol.RunData) jobs.Outcome {
	var details []string
	code := ""
	for _, x := range []struct {
		name string
		r    *protocol.PartResult
	}{{"winget", data.Winget}, {"wu", data.WU}, {"reboot", data.Reboot}} {
		if x.r == nil {
			continue
		}
		details = append(details, x.name+": "+x.r.Detail)
		if x.r.Status == protocol.PartFailed && code == "" {
			code = x.r.Error
		}
	}
	out := done(data, strings.Join(details, "; "))
	if code != "" {
		out.Status, out.Error = protocol.AckFailed, code
	}
	return out
}

// wuPart ist der Teil Windows Update. Ohne Engine meldet er not_implemented.
// chosen sind angehakte Updates (E48), leer ist der Umfang von E14.
func (w *Winget) wuPart(ctx context.Context, chosen []string) wu.PartResult {
	if w.WU == nil {
		return wu.PartResult{Part: &protocol.PartResult{Status: protocol.PartFailed, Error: protocol.ErrCodeNotImplemented,
			Detail: "Windows Update ist in dieser Agent-Version nicht verfügbar"}}
	}
	return w.wuRun(ctx, w.excludedKB(nil), chosen)
}

// wuRun ist ein Durchgang Windows Update. Vorher stellt er die Einstellung
// nach E19 her; eine Korrektur oder ein Fehler dabei steht im Ergebnis, hält
// den Lauf aber nicht auf.
func (w *Winget) wuRun(ctx context.Context, excluded wu.ExcludedFunc, chosen []string) wu.PartResult {
	state, note := w.ensureAutoUpdate()
	report := func(p protocol.Progress) { winget.Report(ctx, p) }
	var res wu.PartResult
	if len(chosen) > 0 {
		res = w.WU.RunChosen(ctx, chosen, excluded, report)
	} else {
		res = w.WU.Run(ctx, excluded, report)
	}
	// Der Lauf hat selbst gesucht: Was er nicht installiert hat, ist der neue
	// Stand für die Übersicht (E34). Ohne geglückte Suche bleibt der alte.
	if res.Searched {
		done := map[string]bool{}
		for _, p := range res.Part.Packages {
			if p.Outcome == protocol.OutcomeInstalled {
				done[p.ID] = true
			}
		}
		w.noteUpdates(res.Scan.Updates, done, nil)
	}
	if state != "" && res.Part != nil {
		res.Part.AutoUpdate = state
		res.Part.Detail = strings.TrimPrefix(res.Part.Detail+"; "+note, "; ")
	}
	return res
}

func (w *Winget) ensureAutoUpdate() (state, note string) {
	if w.AutoUpdate == nil {
		return "", ""
	}
	changed, err := w.AutoUpdate.Ensure()
	switch {
	case err != nil:
		w.Log.Warn("Automatische Installation von Windows nicht abgeschaltet", "err", err)
		return protocol.AutoUpdateFailed, "automatische Installation von Windows nicht abschaltbar: " + protocol.CleanField(err.Error())
	case changed:
		w.Log.Warn("Automatische Installation von Windows war an, jetzt abgeschaltet")
		return protocol.AutoUpdateReset, "automatische Installation von Windows wieder abgeschaltet"
	}
	return "", ""
}

// pending meldet, ob ein Neustart aussteht: laut Windows oder laut den
// Ergebnissen dieses Laufs.
func (w *Winget) pending(data *protocol.RunData, wuPending bool) bool {
	if wuPending {
		return true
	}
	for _, p := range []*protocol.PartResult{data.Winget, data.WU} {
		if p == nil {
			continue
		}
		for _, r := range p.Packages {
			if r.RebootRequired || r.Outcome == protocol.OutcomeRebootRequired {
				return true
			}
		}
	}
	if w.System == nil {
		return false
	}
	ok, err := w.System.RebootPending()
	if err != nil {
		w.Log.Warn("Neustartstatus nicht lesbar", "err", err)
	}
	return ok
}

var rebootText = map[string]string{
	reboot.ReasonUserLoggedOn:  "Neustart ausstehend: jemand ist angemeldet (Regel when_no_user). Neustart per Klick im Webinterface.",
	reboot.ReasonOutsideWindow: "Neustart ausstehend: außerhalb des Wartungsfensters, automatisch erst im nächsten Fenster.",
	reboot.ReasonRuleNever:     "Neustart ausstehend: Regel never, nur per Klick im Webinterface.",
	reboot.ReasonSecondReboot:  "Weiterer Neustart ausstehend, er wartet auf das nächste Fenster.",
	reboot.ReasonNotSaved:      "Neustart ausstehend: Zustand nicht speicherbar, deshalb kein Neustart.",
	reboot.ReasonAborted:       "Neustart wurde abgebrochen (etwa mit shutdown /a).",
	reboot.ReasonShutdownError: "Neustart ließ sich nicht auslösen.",
	reboot.ReasonNotRebooted:   "Der Agent wurde neu gestartet, Windows aber nicht.",
}

func rebootResult(d protocol.RebootData) *protocol.PartResult {
	r := &protocol.PartResult{Status: protocol.PartDone, Reboot: &d}
	switch d.State {
	case protocol.RebootNotNeeded:
		r.Detail = "kein Neustart nötig"
	case protocol.RebootDone:
		r.Detail = "neu gestartet"
		if d.At != "" {
			if t, err := time.Parse(time.RFC3339, d.At); err == nil {
				r.Detail += " um " + t.Local().Format("15:04")
			}
		}
		if d.Warned {
			r.Detail += " nach 15 Minuten Vorwarnung"
		}
		if d.Reason != "" {
			r.Detail += "; " + rebootText[d.Reason]
		}
	case protocol.RebootFailed:
		r.Status, r.Error = protocol.PartFailed, protocol.RebootFailed
		r.Detail = rebootText[d.Reason]
	default:
		r.Detail = rebootText[d.Reason]
	}
	return r
}

// rebootPart entscheidet nach E15 und startet gegebenenfalls neu. nil heißt:
// Der Neustart läuft, der Dienst endet; der Lauf wird danach fortgesetzt.
func (w *Winget) rebootPart(ctx context.Context, data *protocol.RunData, wuPending bool, rest []string) *protocol.PartResult {
	pol := w.policy()
	inWindow := data.Schedule != nil && data.Schedule.InWindow
	users := w.users()
	a := reboot.Decide(pol.Reboot, w.pending(data, wuPending), inWindow, false, users)
	if !a.Reboot {
		return rebootResult(a.Data)
	}
	return w.startReboot(ctx, resumeState{Kind: resumeRun, Data: *data, Rule: pol.Reboot, Warned: a.Warn, Rest: rest}, a.DelaySeconds,
		func() bool {
			// Unmittelbar vor dem Neustart erneut prüfen: Seit der
			// Installation kann sich jemand angemeldet haben.
			return pol.Reboot == protocol.RebootWhenNoUser && w.users() > 0
		})
}

func (w *Winget) users() int {
	if w.System == nil {
		return 1
	}
	n, err := w.System.Users()
	if err != nil {
		// Unklar: zurückhaltend annehmen, jemand ist angemeldet.
		w.Log.Warn("Angemeldete Nutzer nicht ermittelbar", "err", err)
		return 1
	}
	return n
}

// startReboot speichert den Stand, löst den Neustart aus und wartet, bis
// der Dienst endet. abort prüft kurz vor dem Neustart, ob er doch entfällt.
func (w *Winget) startReboot(ctx context.Context, rs resumeState, delay int, abort func() bool) *protocol.PartResult {
	d := protocol.RebootData{State: protocol.RebootPendingState, Rule: rs.Rule, Warned: rs.Warned}
	if w.System == nil {
		d.Reason = reboot.ReasonShutdownError
		d.State = protocol.RebootFailed
		return rebootResult(d)
	}
	rs.BootTime = w.System.BootTime()
	rs.RebootAt = w.Now().Add(time.Duration(delay) * time.Second).UTC()
	raw, _ := json.Marshal(rs)
	if err := jobs.Suspend(ctx, raw); err != nil {
		w.Log.Error("Stand vor dem Neustart nicht gespeichert, kein Neustart", "err", err)
		d.Reason = reboot.ReasonNotSaved
		return rebootResult(d)
	}
	if abort != nil && abort() {
		d.Reason = reboot.ReasonUserLoggedOn
		return rebootResult(d)
	}
	comment := "WinFleet: Neustart für Updates."
	if rs.Warned {
		comment = fmt.Sprintf("WinFleet: Der PC startet in %d Minuten neu, um Updates abzuschließen. Bitte die Arbeit speichern.", delay/60)
	}
	if err := w.System.Shutdown(delay, comment); err != nil {
		w.Log.Error("Neustart nicht ausgelöst", "err", err)
		d.State, d.Reason = protocol.RebootFailed, reboot.ReasonShutdownError
		return rebootResult(d)
	}
	w.Log.Info("Neustart ausgelöst", "in", time.Duration(delay)*time.Second, "regel", rs.Rule, "vorwarnung", rs.Warned)
	winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressPartStart, Part: string(protocol.PartReboot),
		Detail: fmt.Sprintf("Neustart in %d Sekunden", delay)})
	grace := time.Duration(delay)*time.Second + 10*time.Minute
	if w.RebootGrace != nil {
		grace = w.RebootGrace(delay)
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(grace):
		d.State, d.Reason = protocol.RebootFailed, reboot.ReasonAborted
		return rebootResult(d)
	}
}

// resumeRun setzt einen Lauf nach dem Neustart fort: einmal Windows Update
// nachinstallieren, dann melden. Ein weiterer Neustart wartet aufs nächste
// Fenster. Nach angehakten Updates (E48) wird nichts anderes nachinstalliert:
// Es folgen nur Funktionsupdates, die auf den Neustart warteten, sonst eine
// Suche für den Stand im Webinterface.
func (w *Winget) resumeRun(ctx context.Context, want map[protocol.Part]bool, rs *resumeState, chosen []string,
	part func(protocol.Part, func() *protocol.PartResult) *protocol.PartResult) protocol.RunData {
	data := rs.Data
	d := protocol.RebootData{Rule: rs.Rule, Warned: rs.Warned, At: rs.RebootAt.Format(time.RFC3339)}
	if w.System == nil || !reboot.Rebooted(rs.BootTime, w.System.BootTime()) {
		d.State, d.Reason = protocol.RebootFailed, reboot.ReasonNotRebooted
		data.Reboot = rebootResult(d)
		return data
	}
	d.State = protocol.RebootDone
	w.Log.Info("Lauf nach dem Neustart fortgesetzt", "neustart_um", rs.RebootAt)
	if settle := w.SettleAfterBoot; settle > 0 {
		select {
		case <-ctx.Done():
			return data
		case <-time.After(settle):
		}
	}
	// Neustart-Hinweise aus dem ersten Durchgang hat der Neustart erledigt;
	// es zählen nur der zweite Durchgang und der Zustand von Windows.
	after := protocol.RunData{}
	var wuPending bool
	switch {
	case !want[protocol.PartWU] || w.WU == nil:
	case len(chosen) > 0 && len(rs.Rest) == 0:
		if _, err := w.searchUpdates(ctx); err != nil {
			w.Log.Warn("Suche nach dem Neustart gescheitert", "err", err)
		}
	default:
		second := part(protocol.PartWU, func() *protocol.PartResult {
			res := w.wuRun(ctx, w.excludedKB(nil), rs.Rest)
			wuPending = res.RebootPending
			return res.Part
		})
		after.WU = second
		data.WU = mergeWU(data.WU, second)
	}
	if w.pending(&after, wuPending) {
		d.Reason = reboot.ReasonSecondReboot
	}
	data.Reboot = rebootResult(d)
	return data
}

// mergeWU legt den zweiten Durchgang nach dem Neustart über den ersten:
// gleiche Updates nehmen das neuere Ergebnis, neue kommen dazu. Updates, die
// der zweite Durchgang nicht mehr findet, gelten als erledigt.
func mergeWU(first, second *protocol.PartResult) *protocol.PartResult {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	out := &protocol.PartResult{Status: protocol.PartDone}
	index := map[string]int{}
	for _, p := range first.Packages {
		index[p.ID] = len(out.Packages)
		out.Packages = append(out.Packages, p)
	}
	for _, p := range second.Packages {
		if p.Outcome == protocol.OutcomeSkipped || p.Outcome == protocol.OutcomeExcluded {
			if _, ok := index[p.ID]; ok {
				continue
			}
		}
		p.Detail = strings.TrimSpace("nach Neustart " + p.Detail)
		if i, ok := index[p.ID]; ok {
			out.Packages[i] = p
		} else {
			out.Packages = append(out.Packages, p)
		}
	}
	for _, p := range out.Packages {
		if p.Failed() {
			out.Status, out.Error = protocol.PartFailed, protocol.ErrCodePackageFailed
			break
		}
	}
	if second.Status == protocol.PartFailed && second.Error != protocol.ErrCodePackageFailed {
		out.Status, out.Error = protocol.PartFailed, second.Error
	}
	out.Detail = first.Detail + "; nach Neustart: " + second.Detail
	out.AutoUpdate = cmp.Or(second.AutoUpdate, first.AutoUpdate)
	return out
}

// wu.scan: verfügbare Updates mit der Entscheidung des Filters.
func (w *Winget) wuScan(ctx context.Context, _ protocol.Command, _ any) jobs.Outcome {
	if w.WU == nil {
		return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeNotImplemented, Detail: "Windows Update nicht verfügbar"}
	}
	scan, err := w.searchUpdates(ctx)
	if err != nil {
		return searchFailure(err)
	}
	data := protocol.WUScanData{RebootPending: scan.RebootPending, Updates: []protocol.PackageResult{}}
	toInstall := 0
	for _, d := range wu.Filter(scan.Updates, w.excludedKB(nil)) {
		r := d.Result
		if d.Install {
			r = protocol.PackageResult{ID: d.Update.ID(), Name: protocol.CleanField(d.Update.Title)}
			toInstall++
		}
		data.Updates = append(data.Updates, r)
	}
	return done(data, fmt.Sprintf("%d Updates gefunden, %d würden installiert", len(scan.Updates), toInstall))
}

// wu.install: Updates im Umfang von E14 installieren, ohne Neustart.
func (w *Winget) wuInstall(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.WUInstallParams)
	if w.WU == nil {
		return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeNotImplemented, Detail: "Windows Update nicht verfügbar"}
	}
	res := w.wuRun(ctx, w.excludedKB(p.ExcludeKB), nil)
	out := done(res.Part, res.Part.Detail)
	if res.Part.Status == protocol.PartFailed {
		out.Status, out.Error = protocol.AckFailed, res.Part.Error
	}
	return out
}

// system.reboot: Neustart von Hand. Er wirkt immer, auch außerhalb des
// Fensters, und warnt angemeldete Nutzer 15 Minuten vorher.
func (w *Winget) systemReboot(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.RebootParams)
	if rs := w.resume(ctx, resumeReboot); rs != nil {
		d := protocol.RebootData{State: protocol.RebootDone, Rule: "manual", Warned: rs.Warned, At: rs.RebootAt.Format(time.RFC3339)}
		if w.System == nil || !reboot.Rebooted(rs.BootTime, w.System.BootTime()) {
			d.State, d.Reason = protocol.RebootFailed, reboot.ReasonNotRebooted
		}
		r := rebootResult(d)
		out := done(protocol.RunData{Reboot: r}, r.Detail)
		if r.Status == protocol.PartFailed {
			out.Status, out.Error = protocol.AckFailed, r.Error
		}
		return out
	}
	users := w.users()
	delay := reboot.ManualDelay(p.DelaySeconds, users)
	r := w.startReboot(ctx, resumeState{Kind: resumeReboot, Rule: "manual", Warned: users > 0}, delay, nil)
	if r == nil {
		return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeInterrupted, Detail: "Neustart"}
	}
	out := done(protocol.RunData{Reboot: r}, r.Detail)
	if r.Status == protocol.PartFailed || (r.Reboot != nil && r.Reboot.State != protocol.RebootDone) {
		out.Status, out.Error = protocol.AckFailed, protocol.RebootFailed
	}
	return out
}

// InWindowNow meldet für den Heartbeat und Tests, ob jetzt ein Fenster ist.
func (w *Winget) InWindowNow() bool {
	return schedule.InWindow(w.policy(), w.Now(), time.Local)
}
