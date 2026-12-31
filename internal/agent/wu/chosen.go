package wu

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Weitere Gründe für skipped bei angehakten Updates (E48).
const (
	ReasonGone        = "gone"         // wird nicht mehr angeboten
	ReasonRebootFirst = "reboot_first" // Funktionsupdate, solange ein Neustart aussteht
	ReasonStopped     = "stopped"      // nicht begonnen, weil vorher etwas ohne Ergebnis endete
)

// batch ist, was Windows in einem Schritt installiert.
type batch struct {
	updates []Update
	kind    string
	timeout time.Duration
}

// batches legt die Reihenfolge fest: erst alles Gewöhnliche in einem Schritt
// wie im geplanten Lauf, dann jeder Treiber für sich mit eigenem Zeitlimit,
// Funktionsupdates allein und zuletzt.
func (e *Engine) batches(updates []Update) []batch {
	var plain batch
	var drivers, features []batch
	for _, u := range updates {
		switch u.Kind() {
		case protocol.UpdateDriver:
			drivers = append(drivers, batch{[]Update{u}, protocol.UpdateDriver, e.DriverTimeout})
		case protocol.UpdateFeature:
			features = append(features, batch{[]Update{u}, protocol.UpdateFeature, e.FeatureTimeout})
		default:
			plain.updates = append(plain.updates, u)
		}
	}
	var out []batch
	if len(plain.updates) > 0 {
		plain.timeout = e.InstallTimeout
		out = append(out, plain)
	}
	return append(append(out, drivers...), features...)
}

// RunChosen installiert genau die Updates mit diesen UpdateIDs (E48), nichts
// anderes. Ausnahmen gelten auch hier. Was nicht geht, steht mit Grund im
// Ergebnis; Ersatz wird nie installiert.
func (e *Engine) RunChosen(ctx context.Context, ids []string, excluded ExcludedFunc, report Progress) PartResult {
	if report == nil {
		report = func(protocol.Progress) {}
	}
	res := PartResult{Part: &protocol.PartResult{Status: protocol.PartDone, Packages: []protocol.PackageResult{}}}
	add := func(r protocol.PackageResult) { res.Part.Packages = append(res.Part.Packages, r) }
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

	offered := map[string]Update{}
	for _, u := range scan.Updates {
		offered[strings.ToLower(u.UpdateID)] = u
	}
	var take []Update
	for _, id := range ids {
		u, ok := offered[id]
		if !ok {
			add(protocol.PackageResult{ID: Update{UpdateID: id}.ID(), Outcome: protocol.OutcomeSkipped, Reason: ReasonGone,
				Detail: "wird auf diesem PC nicht mehr angeboten"})
			continue
		}
		if r, no := refuse(u, excluded); no {
			add(r)
			continue
		}
		take = append(take, u)
	}
	report(protocol.Progress{Kind: protocol.ProgressInventory, Detail: fmt.Sprintf("Windows Update: %d ausgewählt, %d zu installieren", len(ids), len(take))})

	index, stopped := 0, false
	for _, b := range e.batches(take) {
		first := index + 1
		index += len(b.updates)
		switch {
		case stopped || ctx.Err() != nil:
			for _, u := range b.updates {
				add(skipped(u, ReasonStopped, "nicht begonnen, weil eine Installation davor ohne Ergebnis endete"))
			}
			continue
		case b.kind == protocol.UpdateFeature && res.RebootPending:
			for _, u := range b.updates {
				add(skipped(u, ReasonRebootFirst, "beginnt erst, wenn der ausstehende Neustart erledigt ist"))
				res.AfterReboot = append(res.AfterReboot, strings.ToLower(u.UpdateID))
			}
			continue
		}
		results, pending, ok := e.runBatch(ctx, b, first, len(take), report)
		for _, r := range results {
			add(r)
		}
		res.RebootPending = res.RebootPending || pending
		stopped = !ok
	}
	for _, p := range res.Part.Packages {
		if p.Failed() {
			res.Part.Status, res.Part.Error = protocol.PartFailed, protocol.ErrCodePackageFailed
			break
		}
	}
	res.Part.Detail = summary(res.Part.Packages)
	e.Log.Info("Ausgewählte Windows-Updates beendet", "ergebnis", res.Part.Detail, "neustart_nötig", res.RebootPending)
	return res
}

// refuse meldet, warum ein angehaktes Update nicht installiert wird.
func refuse(u Update, excluded ExcludedFunc) (protocol.PackageResult, bool) {
	if id, why, ok := u.excluded(excluded); ok {
		return protocol.PackageResult{ID: id, Name: protocol.CleanField(u.Title), Outcome: protocol.OutcomeExcluded, Reason: why}, true
	}
	if u.CanRequestUserInput && u.Kind() != protocol.UpdateDriver {
		return skipped(u, ReasonUserInput, "kann eine Eingabe verlangen, als Dienst nicht beantwortbar"), true
	}
	return protocol.PackageResult{}, false
}

func skipped(u Update, reason, detail string) protocol.PackageResult {
	return protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title), Outcome: protocol.OutcomeSkipped, Reason: reason, Detail: detail}
}

// runBatch installiert einen Schritt. ok ist falsch, wenn er ohne Ergebnis
// endete (Zeitlimit, Skriptfehler): Windows arbeitet dann womöglich noch
// daran, und alles Weitere käme ihm in die Quere.
func (e *Engine) runBatch(ctx context.Context, b batch, first, total int, report Progress) (out []protocol.PackageResult, pending, ok bool) {
	ids := make([]string, len(b.updates))
	for i, u := range b.updates {
		ids[i] = strings.ToLower(u.UpdateID)
		report(protocol.Progress{Kind: protocol.ProgressPkgStart, Package: kbOrEmpty(u.ID()), Name: clip(u.Title, 200), Index: first + i, Total: total})
	}
	done := func(i int, r protocol.PackageResult) {
		out = append(out, r)
		report(protocol.Progress{Kind: protocol.ProgressPkgDone, Package: kbOrEmpty(r.ID), Name: clip(b.updates[i].Title, 200),
			Outcome: r.Outcome, Error: r.Error, Index: first + i, Total: total})
	}
	fail := func(code, detail string) {
		for i, u := range b.updates {
			r := protocol.PackageResult{ID: u.ID(), Name: protocol.CleanField(u.Title), Outcome: protocol.OutcomeFailed, Attempts: 1, Error: code, Detail: detail}
			if code == protocol.ErrCodeTimeout {
				r.Outcome = protocol.OutcomeTimeout
			}
			done(i, r)
		}
	}
	e.Log.Info("Windows Update installiert Ausgewähltes", "art", b.kind, "anzahl", len(ids))
	inst, err := e.install(ctx, map[string]any{"update_ids": ids, "chosen": true}, b.timeout)
	if err != nil {
		e.Log.Warn("Installation ausgewählter Updates ohne Ergebnis", "err", err)
		fail(errCode(err), clip(protocol.CleanField(err.Error()), 300))
		return out, false, false
	}
	if inst.SearchHResult != 0 {
		fail("search_failed", "Suche vor der Installation gescheitert, HRESULT "+hres(inst.SearchHResult))
		return out, inst.RebootPending, true
	}
	entries := map[string]InstallEntry{}
	for _, entry := range inst.Results {
		entries[strings.ToLower(entry.UpdateID)] = entry
	}
	for i, u := range b.updates {
		if entry, found := entries[ids[i]]; found {
			done(i, entryResult(u, entry))
		} else {
			done(i, skipped(u, ReasonGone, "bei der Installation nicht mehr angeboten"))
		}
	}
	return out, inst.RebootPending || inst.RebootRequired, true
}
