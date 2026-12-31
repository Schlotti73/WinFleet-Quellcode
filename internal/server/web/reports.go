package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Läufe und Berichte (E18). Der Bericht entsteht aus runs und run_items. Im
// Webinterface steht er im Layout, als Download ist er eine einzelne Datei
// mit eingebettetem CSS, die auch offline lesbar ist. Paketnamen und
// Meldungen kommen von den PCs und werden überall maskiert.

type reportItem struct {
	store.RunItem
	Label    string
	Tone     string
	Versions string
	Note     string
	rank     int
}

type reportPart struct{ Title, State, Tone, Detail string }

type timelineRow struct{ Time, Text string }

type reportData struct {
	Run        store.Run
	StatusText string
	Tone       string
	Summary    string
	Trigger    string
	Duration   string
	Parts      []reportPart
	Items      []reportItem // Programme (winget)
	WUItems    []reportItem // Windows Update
	Timeline   []timelineRow
	DeleteOn   time.Time
	Generated  time.Time
	Standalone bool
	CSS        template.CSS
}

// Reihenfolge in der Paket-Tabelle: was Aufmerksamkeit braucht, zuerst.
var outcomeRank = map[string]int{
	protocol.OutcomeMissingAfter: 0, protocol.OutcomeFailed: 1, protocol.OutcomeTimeout: 1,
	protocol.OutcomeUnclear: 2, protocol.OutcomeAmbiguous: 2, protocol.OutcomeRebootRequired: 3,
	protocol.OutcomeUpgraded: 4, protocol.OutcomeInstalled: 4, protocol.OutcomeUpToDate: 5, protocol.OutcomeNotUpdatable: 6,
	protocol.OutcomeSkipped: 6, protocol.OutcomeExcluded: 7,
	protocol.OutcomeMissingAfterFailure: 0, protocol.OutcomeRestored: 1, protocol.OutcomeReinstalled: 4,
	protocol.OutcomeUninstalled: 4, protocol.OutcomeAlreadyInstalled: 5,
}

func triggerText(r store.Run) string {
	switch r.Trigger {
	case store.TriggerManual:
		if r.Chosen {
			return "Ausgewählte Updates von " + r.CreatedBy
		}
		return "„Jetzt ausführen“ von " + r.CreatedBy
	case store.TriggerSchedule:
		s := "Zeitplan"
		if si := r.Schedule; si != nil {
			switch si.Kind {
			case protocol.RunKindCatchUp:
				s += ", nachgeholt (Fenster " + si.Window.Local().Format("02.01. 15:04") + ")"
			case protocol.RunKindWindow:
				s += ", Fenster " + si.Window.Local().Format("02.01. 15:04")
			}
			if si.ForcedRun {
				s += fmt.Sprintf(", trotz Anmeldung nach %d Verschiebungen", si.Deferrals)
			}
		}
		return s
	}
	return r.Trigger
}

func runStatus(status string) (string, string) {
	if status == "done" {
		return "erfolgreich", "t-ok"
	}
	return "fehlgeschlagen", "t-err"
}

func duration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
}

func itemNote(it store.RunItem) string {
	var parts []string
	switch it.Outcome {
	case protocol.OutcomeNotUpdatable:
		parts = append(parts, "MSIX-Paket: winget kann es als SYSTEM nicht einspielen. Kein Fehler des Laufs.")
	case protocol.OutcomeExcluded:
		if it.Reason != "" {
			parts = append(parts, "Ausnahme: "+it.Reason)
		}
	case protocol.OutcomeSkipped:
		if t, ok := skipText[it.Reason]; ok {
			parts = append(parts, t)
		}
	case protocol.OutcomeInstalled:
		if it.RebootRequired {
			parts = append(parts, "wirksam nach dem Neustart")
		}
	case protocol.OutcomeMissingAfter:
		parts = append(parts, "Das Programm fehlt nach dem Versuch. Bitte prüfen.")
	case protocol.OutcomeMissingAfterFailure:
		parts = append(parts, "Das Programm fehlt: entfernt, Neuinstallation und Wiederherstellung gescheitert.")
	case protocol.OutcomeRestored:
		parts = append(parts, "Neuinstallation gescheitert; die alte Version "+it.RestoreVersion+" ist wieder installiert.")
	case protocol.OutcomeUnclear:
		if it.Step != "" {
			parts = append(parts, "Uninstall-Install unterbrochen; das Programm kann fehlen.")
		}
	}
	if it.Detail != "" && it.Outcome != protocol.OutcomeNotUpdatable {
		parts = append(parts, it.Detail)
	}
	var codes []string
	if it.Status != "" && it.Status != "Ok" {
		codes = append(codes, "Status "+it.Status)
	}
	if it.InstallerErrorCode != 0 {
		codes = append(codes, fmt.Sprintf("Installer %d", it.InstallerErrorCode))
	}
	if it.HResult != 0 {
		codes = append(codes, fmt.Sprintf("HRESULT 0x%08X", uint32(it.HResult)))
	}
	if len(codes) > 0 {
		parts = append(parts, strings.Join(codes, ", "))
	}
	return strings.Join(parts, " · ")
}

// Gründe, aus denen ein Windows-Update nicht installiert wurde (E14).
var skipText = map[string]string{
	"feature_update":     "Funktionsupdate: nie automatisch.",
	"driver":             "Treiber: nie automatisch.",
	"category":           "Nicht im Umfang (nur Sicherheit, kritisch, Rollups).",
	"user_input":         "Verlangt eine Eingabe; als Dienst nicht beantwortbar.",
	"optional":           "Optionales Update.",
	"rejected_by_script": "Vom Installationsskript zurückgewiesen.",
	"gone":               "Bei der Installation nicht mehr angeboten.",
	"reboot_first":       "Funktionsupdate erst nach dem ausstehenden Neustart; danach bitte erneut auswählen.",
	"stopped":            "Nicht begonnen, weil vorher etwas ohne Ergebnis endete. Bitte erneut auswählen.",
}

func eventText(e protocol.Progress) string {
	name := nameOr(e.Name, e.Package)
	switch e.Kind {
	case protocol.ProgressPartStart:
		return partTitle[e.Part] + " beginnt"
	case protocol.ProgressPartDone:
		s := partTitle[e.Part] + ": erledigt"
		if e.Outcome == protocol.PartFailed {
			s = partTitle[e.Part] + ": nicht erledigt"
		}
		if e.Detail != "" {
			s += " (" + e.Detail + ")"
		}
		return s
	case protocol.ProgressInventory:
		return "Inventar: " + e.Detail
	case protocol.ProgressPkgStart:
		if e.From != "" || e.To != "" {
			return fmt.Sprintf("%s: Upgrade %s beginnt", name, versions(e.From, e.To))
		}
		return name + ": Upgrade beginnt"
	case protocol.ProgressPkgRetry:
		return fmt.Sprintf("%s: %s, neuer Versuch in %s", name, e.Error, duration(time.Duration(e.WaitSeconds)*time.Second))
	case protocol.ProgressPkgStep:
		return name + ": " + e.Detail
	case protocol.ProgressPkgDone:
		label, _ := outcome(e.Outcome)
		if e.Error != "" {
			label += ", " + e.Error
		}
		return name + ": " + label
	}
	return e.Kind
}

// buildReport bereitet einen Lauf für den Bericht auf.
func buildReport(r store.Run, items []store.RunItem, now time.Time) reportData {
	d := reportData{Run: r, Trigger: triggerText(r), Generated: now, DeleteOn: r.FinishedAt.Add(store.RunRetention)}
	d.StatusText, d.Tone = runStatus(r.Status)
	if !r.StartedAt.IsZero() {
		d.Duration = duration(r.FinishedAt.Sub(r.StartedAt))
	}
	for _, key := range []string{"winget", "wu", "reboot"} {
		p, ok := r.Parts[key]
		if !ok {
			continue
		}
		rp := reportPart{Title: map[string]string{"winget": "Programme", "wu": "Windows Update", "reboot": "Neustart"}[key], Detail: p.Detail}
		rp.State, rp.Tone = "erledigt", "t-ok"
		if p.Status == protocol.PartFailed {
			rp.State, rp.Tone = "nicht erledigt", "t-err"
			if p.Error == protocol.ErrCodeNotImplemented {
				rp.State, rp.Tone = "noch nicht umgesetzt", "t-off"
			}
		}
		d.Parts = append(d.Parts, rp)
	}
	var failed []string
	for _, it := range items {
		ri := reportItem{RunItem: it, Versions: versions(it.FromVersion, it.ToVersion), Note: itemNote(it), rank: 8}
		ri.Label, ri.Tone = outcome(it.Outcome)
		if rank, ok := outcomeRank[it.Outcome]; ok {
			ri.rank = rank
		}
		if it.Failed() {
			failed = append(failed, nameOr(it.Name, it.ID))
		}
		if it.Part == "wu" {
			d.WUItems = append(d.WUItems, ri)
		} else {
			d.Items = append(d.Items, ri)
		}
	}
	slices.SortStableFunc(d.Items, func(a, b reportItem) int { return a.rank - b.rank })
	slices.SortStableFunc(d.WUItems, func(a, b reportItem) int { return a.rank - b.rank })
	switch {
	case len(failed) == 1:
		d.Summary = failed[0] + " konnte nicht aktualisiert oder installiert werden."
	case len(failed) > 1:
		d.Summary = fmt.Sprintf("%d Pakete oder Updates sind nicht erledigt: %s.", len(failed), strings.Join(failed, ", "))
	case r.Status == "done" && len(items) == 0:
		d.Summary = "Es gab nichts zu aktualisieren."
	case r.Status == "done":
		d.Summary = "Alles erledigt."
	default:
		d.Summary = "Der Lauf ist nicht vollständig erledigt."
		if r.Error != "" {
			d.Summary += " Fehlercode: " + r.Error + "."
		}
	}
	if !r.StartedAt.IsZero() {
		d.Timeline = append(d.Timeline, timelineRow{clock(r.StartedAt), "Lauf gestartet"})
	}
	for _, e := range r.Timeline {
		if e.Kind == protocol.ProgressPkgQueued {
			continue // die Liste vorab gehört in die Live-Ansicht, nicht in den Verlauf
		}
		d.Timeline = append(d.Timeline, timelineRow{clock(e.At), eventText(e)})
	}
	if len(d.Timeline) > 0 {
		d.Timeline = append(d.Timeline, timelineRow{clock(r.FinishedAt), "Lauf beendet: " + d.StatusText})
	}
	return d
}

type runListRow struct {
	store.Run
	StatusText string
	Tone       string
	Trigger    string
	Summary    string
}

func countSummary(r store.Run) string {
	order := []string{protocol.OutcomeMissingAfterFailure, protocol.OutcomeUpgraded, protocol.OutcomeInstalled, protocol.OutcomeReinstalled, protocol.OutcomeRestored,
		protocol.OutcomeFailed, protocol.OutcomeTimeout, protocol.OutcomeMissingAfter,
		protocol.OutcomeUnclear, protocol.OutcomeRebootRequired, protocol.OutcomeUpToDate, protocol.OutcomeNotUpdatable,
		protocol.OutcomeExcluded, protocol.OutcomeAmbiguous, protocol.OutcomeNotInstalled, protocol.OutcomeNotWinget}
	if r.Chosen {
		// Von Hand Gewähltes, das nicht installiert wurde, gehört gesagt; im
		// regelmäßigen Lauf ist es jedes Mal dasselbe Rauschen.
		order = append(order, protocol.OutcomeSkipped)
	}
	var parts []string
	for _, o := range order {
		if n := r.Counts[o]; n > 0 {
			label, _ := outcome(o)
			parts = append(parts, fmt.Sprintf("%d %s", n, label))
		}
	}
	if len(parts) == 0 {
		return "keine Pakete"
	}
	return strings.Join(parts, ", ")
}

type runsData struct {
	Rows  []runListRow
	PC    string // Filter
	PCKey string
}

func (s *Server) getRuns(w http.ResponseWriter, r *http.Request) {
	pc := r.URL.Query().Get("pc")
	if pc != "" && !protocol.ValidAgentID(pc) {
		pc = ""
	}
	list, err := s.Store.ListRuns(r.Context(), pc, 300)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := runsData{PCKey: pc}
	for _, run := range list {
		row := runListRow{Run: run, Trigger: triggerText(run), Summary: countSummary(run)}
		row.StatusText, row.Tone = runStatus(run.Status)
		d.Rows = append(d.Rows, row)
		d.PC = run.Hostname
	}
	s.render(w, r, http.StatusOK, "runs.html", page{Title: "Läufe und Berichte", Nav: "runs", Data: d})
}

func (s *Server) loadReport(w http.ResponseWriter, r *http.Request) (reportData, bool) {
	run, items, err := s.Store.GetRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Lauf gibt es nicht (mehr). Läufe werden nach 90 Tagen gelöscht.")
		return reportData{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return reportData{}, false
	}
	return buildReport(run, items, s.Now()), true
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadReport(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "report.html", page{Title: "Bericht " + d.Run.Hostname, Nav: "runs", Data: d})
}

// getReportFile liefert den Bericht als einzelne HTML-Datei zum Speichern.
func (s *Server) getReportFile(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadReport(w, r)
	if !ok {
		return
	}
	d.Standalone, d.CSS = true, s.reportCSS
	name := fmt.Sprintf("winfleet-bericht-%s-%s.html", strings.ToLower(d.Run.Hostname), d.Run.FinishedAt.Local().Format("20060102-1504"))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	// Die Datei bringt ihr CSS selbst mit; Skripte enthält sie keine.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	if err := s.reportFile.ExecuteTemplate(w, "report_file.html", d); err != nil {
		s.Log.Error("Bericht als Datei", "lauf", d.Run.ID, "err", err)
	}
	s.Log.Info("Bericht heruntergeladen", "lauf", d.Run.ID, "von", actor(r).User)
}
