package backupsvc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/backupjob"
	"github.com/Schlotti73/WinFleet/internal/agent/hypervhost"
	"github.com/Schlotti73/WinFleet/internal/agent/vss"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// HyperV ist der Zugang zu Hyper-V für einen Lauf (hypervhost.Session). Bis
// Release wartet jedes andere Skript des Agents.
type HyperV interface {
	Read(ctx context.Context, guardianKey string) (hypervhost.Info, error)
	Create(ctx context.Context, vms []string) (map[string]hypervhost.Created, error)
	Remove(ctx context.Context, l []hypervhost.Checkpoint, now time.Time) (left []hypervhost.Checkpoint, err error)
	Release()
}

// hvRun sind die VMs eines Laufs (B6, S6).
type hvRun struct {
	host HyperV // nil nach release
	info hypervhost.Info
	err  error
	// rec: Prüfpunkte der Sicherung, über die eine laufende VM sauber in den
	// Stand kommt. pick: VMs, bei denen das nicht ging und die der
	// Hyper-V-Writer sichern soll, falls es ihn gibt. why: Grund, aus dem eine
	// laufende VM keinen Prüfpunkt hat.
	rec   map[string]*hyperv.Recovery
	pick  map[string]bool
	why   map[string]string
	notes []string
}

func (h *hvRun) release() {
	if h != nil && h.host != nil {
		h.host.Release()
		h.host = nil
	}
}

// readHyperV erhebt die VMs vor dem Snapshot. nil heißt, der Lauf sichert
// keine VMs, sonst muss der Aufrufer release rufen. ErrBusy: Ein anderes
// Skript läuft, später erneut.
func (s *Service) readHyperV(ctx context.Context, p protocol.BackupPolicy) (*hvRun, error) {
	if !p.HyperV || s.HyperVHost == nil || !s.HyperVHost() || s.OpenHyperV == nil {
		return nil, nil
	}
	h := &hvRun{rec: map[string]*hyperv.Recovery{}, pick: map[string]bool{}, why: map[string]string{}}
	h.host, h.err = s.OpenHyperV()
	if errors.Is(h.err, hypervhost.ErrBusy) {
		return nil, h.err
	}
	if h.err == nil {
		// Reste zuerst, sonst stünden sie in der Beschreibung.
		s.removeCheckpoints(ctx, h.host, nil)
		h.info, h.err = h.host.Read(ctx, p.GuardianKey)
	}
	if h.err != nil {
		s.Log.Error("VMs nicht erhoben, ihre Dateien kommen ohne Beschreibung in den Stand", "err", h.err)
		return h, nil
	}
	for _, e := range h.info.Errors {
		s.Log.Warn("Hyper-V: nicht lesbar", "was", e)
	}
	return h, nil
}

// sameVolume: Der Writer sichert eine VM nur dann im Betrieb, wenn ihre
// Prüfpunkte auf demselben Volume liegen wie die Festplatten; sonst hielte er
// sie an (Microsoft, „Backing up and restoring virtual machines“).
func sameVolume(v *hyperv.VM, vols []vss.Volume) bool {
	sv, _, ok := vss.Locate(v.SnapshotPath, vols)
	if !ok {
		return false
	}
	for _, d := range v.Disks {
		if d.PassThrough || d.Path == "" {
			continue
		}
		if dv, _, ok := vss.Locate(d.Path, vols); !ok || dv.GUID != sv.GUID {
			return false
		}
	}
	return true
}

// checkpointsFile hält fest, welche Prüfpunkte der Sicherung noch zu löschen
// sind. Der Eintrag steht dort, bevor Hyper-V sie anlegt.
const checkpointsFile = "checkpoints.json"

// checkpointSlack: So lange nach dem Zeitlimit des Skripts kann ein
// Prüfpunkt noch entstehen, den es verlangt hat.
const checkpointSlack = 10 * time.Minute

func (s *Service) loadCheckpoints() error {
	b, err := os.ReadFile(filepath.Join(s.State, checkpointsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var l []hypervhost.Checkpoint
	if err := json.Unmarshal(b, &l); err != nil {
		s.Log.Error("Liste der Prüfpunkte der Sicherung unlesbar; im Hyper-V-Manager nach übrigen Wiederherstellungsprüfpunkten sehen", "err", err)
		return nil
	}
	s.left = l
	return nil
}

func (s *Service) saveCheckpoints() error {
	path := filepath.Join(s.State, checkpointsFile)
	if len(s.left) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(s.left)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// createCheckpoints legt für jede laufende VM, deren Gast mitmacht, einen
// Produktionsprüfpunkt an (S6). Direkt danach kommt der Snapshot, dann
// removeCheckpoints. Wo es nicht geht, bleibt der Hyper-V-Writer, den es unter
// Windows 11 nicht gibt, sonst „wie nach einem Stromausfall“.
func (s *Service) createCheckpoints(ctx context.Context, h *hvRun, vols []vss.Volume) {
	if h == nil || h.err != nil {
		return
	}
	byID := map[string]*hyperv.VM{}
	var ids []string
	fail := func(v *hyperv.VM, msg string) {
		s.Log.Warn("Prüfpunkt für die Sicherung nicht angelegt", "vm", v.Name, "id", v.ID, "err", msg)
		h.notes = append(h.notes, clip(clean(v.Name+": Prüfpunkt für die Sicherung: "+msg), 1000))
		h.why[v.ID], h.pick[v.ID] = hyperv.ReasonCheckpoint, sameVolume(v, vols)
	}
	for i := range h.info.VMs {
		v := &h.info.VMs[i]
		ok, why := v.Selectable()
		switch {
		case !ok:
			h.why[v.ID] = why
		case slices.ContainsFunc(s.left, func(c hypervhost.Checkpoint) bool { return c.VM == v.ID }):
			fail(v, "Der vom letzten Lauf ist noch nicht gelöscht.")
		default:
			byID[v.ID] = v
			ids = append(ids, v.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	before, now := s.left, s.Now()
	for _, id := range ids {
		s.left = append(s.left[:len(s.left):len(s.left)], hypervhost.Checkpoint{VM: id,
			From: now.Add(-5 * time.Second), To: now.Add(hypervhost.CreateTimeout(len(ids)) + checkpointSlack)})
	}
	if err := s.saveCheckpoints(); err != nil {
		// Ohne den Vermerk bliebe nach einem Absturz ein Prüfpunkt liegen.
		s.left = before
		for _, id := range ids {
			fail(byID[id], "Vermerk nicht gespeichert: "+err.Error())
		}
		return
	}
	res, err := h.host.Create(ctx, ids)
	all := s.left
	s.left = nil
	for _, c := range all {
		v := byID[c.VM]
		if v == nil {
			s.left = append(s.left, c)
			continue
		}
		r, known := res[c.VM]
		switch {
		case err != nil:
			fail(v, err.Error())
		case !known:
			fail(v, "ohne Ergebnis")
		case r.ID == "" || r.VM == nil:
			fail(v, r.Error)
		default:
			if rec, serr := r.VM.SplitRecovery(r.ID); serr != nil {
				fail(v, serr.Error())
			} else {
				*v, h.rec[c.VM] = *r.VM, rec
			}
		}
		c.ID = r.ID
		if err != nil || !known || r.ID != "" || r.Unsure {
			s.left = append(s.left, c)
		}
	}
	if err := s.saveCheckpoints(); err != nil {
		// Der Vermerk ohne Kennung steht noch und genügt.
		s.Log.Warn("Prüfpunkte der Sicherung nicht vermerkt", "err", err)
	}
	// Was nicht in die Beschreibung kommt, darf auch nicht in den Snapshot.
	s.removeCheckpoints(ctx, h.host, func(c hypervhost.Checkpoint) bool { return h.rec[c.VM] == nil })
}

// removeCheckpoints löscht Prüfpunkte der Sicherung, für die which zusagt
// (nil: alle), auch wenn der Dienst gerade endet; dann höchstens eine Minute.
// Was übrig bleibt, kommt beim nächsten tidyCheckpoints wieder dran.
func (s *Service) removeCheckpoints(ctx context.Context, host HyperV, which func(hypervhost.Checkpoint) bool) {
	var todo, keep []hypervhost.Checkpoint
	for _, c := range s.left {
		if which == nil || which(c) {
			todo = append(todo, c)
		} else {
			keep = append(keep, c)
		}
	}
	if len(todo) == 0 {
		return
	}
	c, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(time.Minute, cancel) })
	defer stop()
	left, err := host.Remove(c, todo, s.Now())
	if err != nil {
		s.Log.Error("Prüfpunkte der Sicherung nicht gelöscht, neuer Versuch folgt", "vms", len(left), "err", err)
	}
	s.left = append(keep, left...)
	s.nextTidy = s.Now().Add(s.Retry)
	if err := s.saveCheckpoints(); err != nil {
		s.Log.Warn("Prüfpunkte der Sicherung nicht vermerkt", "err", err)
	}
}

// tidyCheckpoints löscht, was ein abgebrochener Lauf übrig ließ, beim Start
// des Dienstes und danach alle Retry, auch ohne Sicherungs-Policy.
func (s *Service) tidyCheckpoints(ctx context.Context) {
	if len(s.left) == 0 || s.OpenHyperV == nil || s.Now().Before(s.nextTidy) {
		return
	}
	s.nextTidy = s.Now().Add(s.Retry)
	host, err := s.OpenHyperV()
	if err != nil {
		if !errors.Is(err, hypervhost.ErrBusy) {
			s.Log.Error("Prüfpunkte der Sicherung nicht gelöscht, neuer Versuch folgt", "err", err)
		}
		return
	}
	defer host.Release()
	s.removeCheckpoints(ctx, host, nil)
}

// options sind die Vorgaben für den Snapshot. Auf einem Hyper-V-Host immer
// mit Auswahl, auch wenn die VMs nicht dazugehören: Ohne sie dürfte der
// Writer VMs anhalten.
func (s *Service) snapshotOptions(h *hvRun) vss.Options {
	o := vss.Options{Select: s.HyperVHost != nil && s.HyperVHost()}
	if h != nil {
		for _, v := range h.info.VMs {
			if h.pick[v.ID] {
				o.VMs = append(o.VMs, v.ID)
			}
		}
	}
	return o
}

// attach legt die Beschreibungen in den Lauf und den Teil des Berichts dazu.
func (h *hvRun) attach(s *Service, job *backupjob.Job, set *vss.Set, vols []vss.Volume, key string) {
	rep := &protocol.BackupHyperV{VMs: []protocol.BackupVM{}}
	job.Base.HyperV = rep
	if h.err != nil {
		rep.Error = clip(clean(h.err.Error()), 1000)
		return
	}
	for _, e := range slices.Concat(h.notes, h.info.Errors) {
		if len(rep.Notes) < protocol.MaxReportList {
			rep.Notes = append(rep.Notes, e)
		}
	}
	writer := hyperv.ReasonNoWriter
	if set.HyperVWriter {
		writer = ""
	}
	for _, w := range set.Writers {
		if w.ID == hyperv.WriterID && w.Failed() {
			writer = hyperv.ReasonWriterFailed
		}
	}
	mem := backupjob.Volume{GUID: hyperv.VolumeGUID, Label: hyperv.VolumeLabel, Files: []backupjob.MemFile{}}
	watch := map[string][]backupjob.Watch{} // je VM
	lost := map[string][]string{}
	for i := range h.info.VMs {
		v := &h.info.VMs[i]
		caption, selected := set.Selected[v.ID]
		cons, why := v.Rate(selected, writer, h.why[v.ID])
		files := v.Files
		rec := h.rec[v.ID]
		if rec != nil {
			cons, why = hyperv.ConsistencyCheckpoint, ""
			files = slices.Concat(v.Files, rec.Files)
		}
		s.Log.Info("VM", "name", v.Name, "id", v.ID, "zustand", v.State, "konsistenz", cons, "grund", why, "writer", caption, "dateien", len(files))
		var places []hyperv.Place
		var seen []backupjob.Watch
		for _, f := range files {
			w := backupjob.Watch{}
			if vol, rel, ok := vss.Locate(f, vols); ok && rel != "" {
				w = backupjob.Watch{Volume: vol.GUID, Path: rel}
				places = append(places, hyperv.Place{Path: f, Volume: vol.GUID, Rel: rel})
			}
			seen = append(seen, w)
		}
		d := &hyperv.Description{Format: hyperv.Format, Host: h.info.Host, Taken: set.Created.UTC(), VM: *v, Recovery: rec, Places: places, Consistency: cons, Reason: why}
		b, err := d.Encode()
		if err != nil {
			rep.Notes = append(rep.Notes, clip(clean(v.Name+": "+err.Error()), 1000))
			continue
		}
		mem.Files = append(mem.Files, backupjob.MemFile{Name: hyperv.FileName(v.ID), Data: b})
		rep.VMs = append(rep.VMs, protocol.BackupVM{ID: v.ID, Name: v.Name, State: v.State, TPM: v.TPM, Consistency: cons, Reason: why})
		watch[v.ID], lost[v.ID] = seen, files
		for _, w := range seen {
			if w.Volume != "" {
				job.Watch = append(job.Watch, w)
			}
		}
	}
	if len(rep.Notes) > protocol.MaxReportList {
		rep.Notes = rep.Notes[:protocol.MaxReportList]
	}
	if h.info.NeedsGuardian {
		rep.Guardian = protocol.GuardianFailed
		switch {
		case h.info.Guardian != nil:
			if b, err := h.info.Guardian.Encode(); err == nil {
				mem.Files = append(mem.Files, backupjob.MemFile{Name: hyperv.GuardianName, Data: b})
				rep.Guardian = protocol.GuardianSealed
			}
		case key == "":
			rep.Guardian = protocol.GuardianNoKey
		}
		if rep.Guardian != protocol.GuardianSealed {
			s.Log.Warn("Guardian-Zertifikate nicht im Stand; VMs mit vTPM starten auf einem anderen Host nicht", "grund", rep.Guardian)
		}
	}
	job.Volumes = append(job.Volumes, mem)
	job.Finish = func(r *backupjob.Report, saved func(backupjob.Watch) (int64, bool)) {
		for i := range r.HyperV.VMs {
			v := &r.HyperV.VMs[i]
			for k, x := range watch[v.ID] {
				if n, ok := saved(x); ok {
					v.Files++
					v.Bytes += n
					continue
				}
				v.MissingTotal++
				if len(v.Missing) < protocol.MaxReportMissing {
					v.Missing = append(v.Missing, lost[v.ID][k])
				}
			}
			if v.MissingTotal > 0 {
				s.Log.Warn("VM unvollständig im Stand", "name", v.Name, "fehlen", v.MissingTotal, "etwa", v.Missing[0])
			}
		}
	}
}

// clean macht aus einer Meldung eine Zeile.
func clean(s string) string { return strings.Join(strings.Fields(fmt.Sprint(s)), " ") }
