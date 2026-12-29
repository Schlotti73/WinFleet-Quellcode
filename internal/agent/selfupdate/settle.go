package selfupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// Sink nimmt das Ergebnis entgegen (der Spool).
type Sink interface {
	Put(protocol.Result) error
}

// Busy meldet, ob ein Update offen ist. Solange hält die Warteschlange an.
func (u *Updater) Busy() bool {
	_, err := os.Stat(u.Files.State)
	return err == nil
}

// Contact meldet einen angenommenen Heartbeat. Ein frisch getauschter Agent
// bestätigt damit seine Version.
func (u *Updater) Contact() {
	u.init()
	u.mu.Lock()
	u.contact = true
	u.mu.Unlock()
	u.Kick()
}

// Kick lässt Run sofort nachsehen.
func (u *Updater) Kick() {
	u.init()
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *Updater) contacted() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.contact
}

// InterruptHook sorgt dafür, dass ein beim Tausch unterbrochener Auftrag
// agent.update kein zweites Ergebnis erzeugt: Das Ergebnis entsteht aus dem
// Stand.
func (u *Updater) InterruptHook(c protocol.Command) (jobs.Interruption, bool) {
	if c.Name != protocol.CmdAgentUpdate {
		return jobs.Interruption{}, false
	}
	st, err := LoadState(u.Files.State)
	if err != nil || st == nil || st.CommandID != c.ID {
		return jobs.Interruption{}, false
	}
	return jobs.Interruption{Skip: true}, true
}

// Run wertet den Stand aus, bis ctx endet. done läuft, wenn ein Update
// abgeschlossen ist (die Warteschlange kann weiterarbeiten).
func (u *Updater) Run(ctx context.Context, sink Sink, done func()) {
	u.init()
	for {
		if finished := u.step(sink); finished && done != nil {
			done()
		}
		wait := 5 * time.Second
		if !u.Busy() {
			wait = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-u.wake:
		case <-time.After(wait):
		}
	}
}

// step liefert true, wenn ein Update gerade abgeschlossen wurde.
func (u *Updater) step(sink Sink) bool {
	if !u.work.TryLock() {
		return false // Prepare läuft; danach weckt Kick erneut
	}
	defer u.work.Unlock()
	st, err := LoadState(u.Files.State)
	if err != nil {
		// Unlesbarer Stand: nicht raten. Zur Untersuchung beiseitelegen,
		// damit die Warteschlange nicht für immer steht.
		u.Log.Error("Stand des Agent-Updates unlesbar, beiseitegelegt", "err", err)
		os.Rename(u.Files.State, u.Files.State+".kaputt")
		return true
	}
	if st == nil {
		u.cleanLeftovers()
		return false
	}
	now := u.Now()
	me := u.Version
	switch {
	case me == st.To && (st.Phase == PhaseStaged || st.Phase == PhaseTrial):
		// Probezeit der neuen Version: bestätigen, sobald der Server
		// erreicht ist. Den Rest entscheidet der Wächter.
		if u.contacted() {
			c, _ := LoadConfirmation(u.Files.Confirm)
			if c == nil || c.Version != me {
				if err := writeJSON(u.Files.Confirm, Confirmation{Version: me, At: now.UTC()}); err != nil {
					u.Log.Error("Bestätigung des Updates nicht geschrieben", "err", err)
					return false
				}
				u.Log.Info("Neue Version hat den Server erreicht und ist bestätigt", "version", me)
				return false
			}
			// Bestätigt, aber kein Wächter mehr da (abgestürzt): selbst
			// abschließen, sobald die Probezeit klar vorbei ist.
			if !u.Platform.GuardRunning() && now.Sub(c.At) > 2*time.Minute {
				u.Log.Warn("Wächter beendet, ohne das Update abzuschließen; schließe selbst ab")
				return u.finish(sink, *st, true, "", "")
			}
			return false
		}
		// Ohne Bestätigung und ohne Wächter nach der Probezeit: Wächter neu
		// starten, damit er die alte Version wiederherstellt.
		if !st.Deadline.IsZero() && now.After(st.Deadline.Add(time.Minute)) && !u.Platform.GuardRunning() &&
			now.Sub(u.guardKick) > 2*time.Minute {
			u.guardKick = now
			u.Log.Warn("Probezeit abgelaufen, Wächter läuft nicht; starte ihn erneut")
			if err := u.Platform.StartGuard(u.Files.PrevExe); err != nil {
				u.Log.Error("Wächter nicht gestartet", "err", err)
			}
		}
		return false
	case me == st.To && st.Phase == PhaseDone:
		if u.Platform.GuardRunning() {
			return false
		}
		return u.finish(sink, *st, true, "", "")
	case me == st.From && st.Phase == PhaseRolledBack:
		if u.Platform.GuardRunning() {
			return false
		}
		code := st.Code()
		return u.finish(sink, *st, false, code, st.Detail)
	case me == st.From && (st.Phase == PhaseStaged || st.Phase == PhaseTrial):
		if u.Platform.GuardRunning() {
			return false
		}
		since := u.started
		if st.StartedAt.After(since) {
			since = st.StartedAt
		}
		if now.Sub(since) < u.StagedGrace {
			return false
		}
		if st.Phase == PhaseStaged {
			return u.finish(sink, *st, false, protocol.ErrCodeGuardFailed, "Der Wächter hat die Datei nicht getauscht; der Agent läuft unverändert weiter")
		}
		return u.finish(sink, *st, false, protocol.ErrCodeRolledBack, fmt.Sprintf("Version %s lief nicht und wurde durch %s ersetzt", st.To, st.From))
	default:
		if u.Platform.GuardRunning() {
			return false
		}
		return u.finish(sink, *st, false, protocol.ErrCodeGuardFailed,
			fmt.Sprintf("Stand %s (%s nach %s) passt nicht zur laufenden Version %s", st.Phase, st.From, st.To, me))
	}
}

// Code liefert den Fehlercode eines Rücksprungs.
func (st State) Code() string {
	if st.ErrorCode != "" {
		return st.ErrorCode
	}
	return protocol.ErrCodeRolledBack
}

// finish legt das Ergebnis ab, räumt auf und löscht den Stand. In dieser
// Reihenfolge entsteht bei einem Absturz höchstens ein zweites, gleiches
// Ergebnis, das der Server verwirft.
func (u *Updater) finish(sink Sink, st State, ok bool, code, detail string) bool {
	now := u.Now().UTC()
	started := st.StartedAt
	if started.IsZero() || started.After(now) {
		started = now
	}
	data := protocol.AgentUpdateData{From: st.From, To: st.To, RuntimeFrom: st.RuntimeFrom, RuntimeTo: st.RuntimeTo, RolledBack: !ok && code == protocol.ErrCodeRolledBack}
	raw, _ := json.Marshal(data)
	r := protocol.Result{CommandID: st.CommandID, Status: protocol.AckDone, StartedAt: started, FinishedAt: now, Data: raw}
	if !ok {
		r.Status, r.Error, r.Detail = protocol.AckFailed, code, clip(detail, 2000)
	}
	if protocol.ValidCommandID(st.CommandID) {
		if err := sink.Put(r); err != nil {
			u.Log.Error("Ergebnis des Updates nicht abgelegt", "err", err)
			return false
		}
	}
	if ok {
		u.Log.Info("Agent-Update abgeschlossen", "von", st.From, "nach", st.To, "laufzeit", st.RuntimeTo)
		// Altes Laufzeitpaket erst jetzt löschen: bis zur Bestätigung war es
		// der Rückweg.
		if err := runner.RemoveOtherRuntimes(u.RuntimeBase, u.Pin.Version); err != nil {
			u.Log.Warn("Alte Laufzeitpakete nicht gelöscht", "err", err)
		}
		u.removeOtherZips(u.Pin.Version)
	} else {
		u.Log.Warn("Agent-Update gescheitert", "von", st.From, "nach", st.To, "code", code, "detail", detail)
		if code == protocol.ErrCodeRolledBack {
			if err := AddFailed(u.Files.Failed, FailedVersion{Version: st.To, At: now, Detail: clip(detail, 300)}); err != nil {
				u.Log.Error("Gescheiterte Version nicht gemerkt", "err", err)
			}
		}
		if st.RuntimeTo != st.RuntimeFrom {
			u.discardRuntime(st.RuntimeTo)
		}
	}
	if err := u.Platform.RemoveGuard(); err != nil {
		u.Log.Warn("Aufgabe des Wächters nicht entfernt", "err", err)
	}
	os.Remove(u.Files.Confirm)
	os.RemoveAll(u.Files.UpdateDir)
	if err := os.Remove(u.Files.State); err != nil && !os.IsNotExist(err) {
		u.Log.Error("Stand des Updates nicht gelöscht", "err", err)
	}
	return true
}

// cleanLeftovers räumt nach einem abgeschlossenen Update auf, was beim
// letzten Mal liegen blieb (etwa die Datei des Wächters, die noch lief).
func (u *Updater) cleanLeftovers() {
	if _, err := os.Stat(u.Files.UpdateDir); err == nil && !u.Platform.GuardRunning() {
		os.RemoveAll(u.Files.UpdateDir)
	}
	os.Remove(u.Files.Confirm)
}

func (u *Updater) removeOtherZips(keep string) {
	entries, err := os.ReadDir(u.Files.ZipDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Name() != release.RuntimeFile(keep) {
			os.Remove(filepath.Join(u.Files.ZipDir, e.Name()))
		}
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	for len(string(r)) > n {
		r = r[:len(r)-1]
	}
	return strings.TrimSpace(string(r))
}
