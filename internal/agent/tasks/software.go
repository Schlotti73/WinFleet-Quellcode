package tasks

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/winget"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Software-Aufträge (M7): winget.search, winget.install, winget.uninstall
// und winget.reinstall. Ausnahmen (E16) gelten für Upgrades und
// Uninstall-Install; eine ausdrückliche Installation oder Entfernung ist eine
// bewusste Entscheidung im Webinterface und wird nicht ausgenommen.

func (w *Winget) search(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.SearchParams)
	d, err := w.Engine.Search(ctx, p.Query)
	if err != nil {
		return inventoryFailure(err)
	}
	detail := fmt.Sprintf("%d Treffer für „%s“", len(d.Hits), p.Query)
	if d.Truncated {
		detail += ", weitere nicht gezeigt"
	}
	return done(d, detail)
}

// packageOutcome meldet ein Paketergebnis; ok sind die Ergebnisse, die den
// Auftrag erfüllen.
func packageOutcome(r protocol.PackageResult, ok ...string) jobs.Outcome {
	out := done(protocol.UpgradeData{Package: r}, describe(r))
	for _, o := range ok {
		if r.Outcome == o {
			return out
		}
	}
	out.Status, out.Error = protocol.AckFailed, packageCode(r)
	return out
}

func (w *Winget) install(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.PackageParams)
	r := w.Engine.Install(ctx, p.ID, "")
	w.refreshAfterRun(ctx)
	return packageOutcome(r, protocol.OutcomeInstalled, protocol.OutcomeAlreadyInstalled, protocol.OutcomeRebootRequired)
}

func (w *Winget) uninstall(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.PackageParams)
	r := w.Engine.Uninstall(ctx, p.ID)
	w.refreshAfterRun(ctx)
	// Nicht installiert: Der gewünschte Zustand besteht schon.
	return packageOutcome(r, protocol.OutcomeUninstalled, protocol.OutcomeNotInstalled, protocol.OutcomeRebootRequired)
}

func (w *Winget) reinstall(ctx context.Context, _ protocol.Command, params any) jobs.Outcome {
	p := params.(*protocol.PackageParams)
	winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressPkgStart, Package: p.ID, Detail: "Uninstall-Install"})
	r := w.Engine.Reinstall(ctx, p.ID, "")
	winget.Report(ctx, protocol.Progress{Kind: protocol.ProgressPkgDone, Package: r.ID, Name: r.Name, From: r.FromVersion,
		To: r.ToVersion, Attempt: r.Attempts, Outcome: r.Outcome, Error: r.Error, Detail: clipRunes(r.Detail, 200)})
	w.refreshAfterRun(ctx)
	return packageOutcome(r, protocol.OutcomeReinstalled)
}

// Interrupted ergänzt das Ergebnis eines Auftrags, der mitten in
// Uninstall-Install beendet wurde (jobs.WithInterrupted). Ohne passenden
// Stand bleibt es beim Standardtext. Danach wird das Inventar bald neu
// erhoben, damit der Server sieht, ob das Programm fehlt.
func (w *Winget) Interrupted(j *winget.Journal) func(protocol.Command) (string, json.RawMessage) {
	return func(c protocol.Command) (string, json.RawMessage) {
		if j == nil {
			return "", nil
		}
		st, err := j.Load()
		if err != nil {
			w.Log.Warn("Stand von Uninstall-Install unlesbar", "err", err)
			return "", nil
		}
		if st == nil || st.CommandID != c.ID {
			return "", nil
		}
		if err := j.Clear(); err != nil {
			w.Log.Warn("Stand von Uninstall-Install nicht gelöscht", "err", err)
		}
		w.InventorySoon()
		r := protocol.PackageResult{ID: st.Package, Name: st.Name, Outcome: protocol.OutcomeUnclear, Error: protocol.ErrCodeInterrupted,
			FromVersion: st.From, Step: st.Step, RestoreVersion: st.Restore}
		if !protocol.ValidPackageID(r.ID) {
			return "", nil
		}
		r.Detail = fmt.Sprintf("Agent wurde während Uninstall-Install im Schritt „%s“ beendet; das Programm kann fehlen", stepTitle[st.Step])
		w.Log.Warn("Uninstall-Install unterbrochen", "paket", st.Package, "schritt", st.Step)
		var data any = protocol.UpgradeData{Package: r}
		if c.Name == protocol.CmdRunNow {
			data = protocol.RunData{Winget: &protocol.PartResult{Status: protocol.PartFailed, Error: protocol.ErrCodeInterrupted,
				Detail: r.Detail, Packages: []protocol.PackageResult{r}}}
		}
		b, err := json.Marshal(data)
		if err != nil {
			return r.Detail, nil
		}
		return r.Detail, b
	}
}

var stepTitle = map[string]string{
	protocol.StepCheck: "Prüfung", protocol.StepUninstall: "Entfernen",
	protocol.StepInstall: "Neuinstallation", protocol.StepRestore: "Wiederherstellung",
}
