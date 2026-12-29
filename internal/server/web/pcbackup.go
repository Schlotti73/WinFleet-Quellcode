package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Bereich Sicherung im PC-Detail (B4): Zustand, Stände, letzte Läufe und
// „Jetzt sichern“. Stände und Belegung kommen aus backup/health.json, damit
// die Seite den Index nicht öffnet (wie die Seite Speicher).

// backupRunLifetime: So lange wartet „Jetzt sichern“ auf einen PC, der
// gerade aus ist.
const backupRunLifetime = 24 * time.Hour

type pcBackup struct {
	State, Tone, Origin string
	Active              bool
	TooOld              bool
	MinAgent            string
	Windows             string
	Overdue             string
	Requested           bool // „Jetzt sichern“ wartet oder läuft
	LastDone            store.BackupRun
	// FirstUploaded: hochgeladen, solange es noch keinen Stand gibt
	// (erste Sicherung über mehrere Fenster, I17).
	FirstUploaded int64
	Live          []backupProgress // laufender Lauf (E35)
	// Aus health.json; HasStats false, solange es keine gibt.
	HasStats  bool
	StatsAt   time.Time
	Snapshots int
	Logical   int64
	Own       int64
	Shared    int64
	Damaged   int
	Runs      []backupRunRow
	// HaltedRun ist der angehaltene Lauf, der auf die Freigabe wartet (I23).
	HaltedRun string
	// Dauerhaft behaltene Stände (S10); KeptSet für die Tabelle der Läufe.
	Kept    []store.KeptSnapshot
	KeptSet map[string]bool
	// VMs des letzten Stands, nil ohne Hyper-V (S6).
	VMs *protocol.BackupHyperV
	// Markers sind die Markierungsdateien des PCs (I13).
	Markers pcMarkers
}

type backupRunRow struct {
	store.BackupRun
	Trigger, StatusText, Tone, ReasonText string
	store.BackupFigures                   // aus dem Bericht, null ohne
}

var backupStatusTexts = map[string][2]string{
	store.BackupRunning: {"läuft", "t-run"},
	store.BackupDone:    {"abgeschlossen", "t-ok"},
	store.BackupAborted: {"abgebrochen", "t-warn"},
	store.BackupFailed:  {"fehlgeschlagen", "t-err"},
	store.BackupHalted:  {"angehalten", "t-warn"},
}

// backupReasons übersetzt die Gründe beendeter Läufe; unbekannte erscheinen
// als Code.
var backupReasons = map[string]string{
	"window_end":       "Fenster zu Ende",
	"shutdown":         "PC fährt herunter",
	"battery":          "auf Akku",
	"metered":          "getaktete Verbindung",
	"agent_update":     "Agent-Update, wird fortgesetzt",
	"vss":              "Schattenkopie fehlgeschlagen",
	"vss_busy":         "Schattenkopie belegt",
	"error":            "Fehler",
	"cancelled":        "im Webinterface abgebrochen",
	"no_space":         "kaum Platz im Repository",
	"server_stop":      "Server beendet",
	"superseded":       "durch neuen Lauf ersetzt",
	"timeout":          "keine Verbindung mehr",
	"run_limit":        "Höchstmenge je Lauf erreicht",
	"policy_changed":   "Einstellungen geändert",
	"repo_unavailable": "Repository nicht erreichbar",
}

func backupRunView(r store.BackupRun) backupRunRow {
	row := backupRunRow{BackupRun: r, Trigger: "Fenster"}
	if r.Trigger == protocol.BackupTriggerNow {
		row.Trigger = "Jetzt sichern"
	}
	st, ok := backupStatusTexts[r.Status]
	if !ok {
		st = [2]string{r.Status, "t-off"}
	}
	row.StatusText, row.Tone = st[0], st[1]
	if r.Reason != "" {
		row.ReasonText = r.Reason
		if t, ok := backupReasons[r.Reason]; ok {
			row.ReasonText = t
		}
	}
	return row
}

// loadPCBackup sammelt den Bereich Sicherung für den PC a.
func (s *Server) loadPCBackup(ctx context.Context, a store.Agent) (pcBackup, error) {
	now := s.Now()
	d, err := policy.Load(ctx, s.Store)
	if err != nil {
		return pcBackup{}, err
	}
	be := d.BackupFor(a)
	b := pcBackup{Active: be.Active(), TooOld: be.TooOld, MinAgent: protocol.MinAgentBackup, Origin: be.Origins[policy.KeyBackupEnabled].Label()}
	switch {
	case be.TooOld:
		b.State, b.Tone = "Agent zu alt", "t-warn"
	case be.Enabled:
		b.State, b.Tone = "eingeschaltet", "t-ok"
	default:
		b.State, b.Tone = "aus", "t-off"
	}
	b.Windows = "kein Fenster (nur „Jetzt sichern“)"
	if len(be.Policy.Windows) > 0 {
		b.Windows = windowsText(be.Policy.Windows)
	}
	runs, err := s.Store.BackupRuns(ctx, a.ID, 10)
	if err != nil {
		return b, err
	}
	figures, err := s.Store.BackupRunFigures(ctx, a.ID, 10)
	if err != nil {
		return b, err
	}
	for _, r := range runs {
		row := backupRunView(r)
		row.BackupFigures = figures[r.ID]
		b.Runs = append(b.Runs, row)
	}
	b.Live = s.activeBackups(ctx, []store.Agent{a}, a.ID)
	if b.LastDone, err = s.Store.LastBackupDone(ctx, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return b, err
	}
	if b.Kept, err = s.Store.KeptSnapshots(ctx, a.ID); err != nil {
		return b, err
	}
	b.KeptSet = map[string]bool{}
	for _, k := range b.Kept {
		b.KeptSet[k.Snapshot] = true
	}
	var markers []protocol.BackupMarker
	if b.LastDone.ID != "" {
		raw, err := s.Store.BackupRunReport(ctx, b.LastDone.ID)
		if err != nil {
			return b, err
		}
		var rep protocol.BackupReport
		if len(raw) > 0 && json.Unmarshal(raw, &rep) == nil {
			b.VMs, markers = rep.HyperV, rep.Markers
		}
	}
	if b.Markers, err = s.loadPCMarkers(ctx, a.ID, markers); err != nil {
		return b, err
	}
	if b.LastDone.ID == "" {
		if b.FirstUploaded, err = s.Store.BackupUploadedTotal(ctx, a.ID); err != nil {
			return b, err
		}
	}
	if b.Requested, err = s.Store.ActiveJob(ctx, a.ID, protocol.CmdBackupRun, now); err != nil {
		return b, err
	}
	halted, err := backuprun.FindHalted(ctx, s.Store)
	if err != nil {
		return b, err
	}
	for _, h := range halted {
		if h.AgentID == a.ID {
			b.HaltedRun = h.RunID
		}
	}
	overdue, err := backuprun.FindOverdue(ctx, s.Store, now)
	if err != nil {
		return b, err
	}
	for _, o := range overdue {
		if o.AgentID == a.ID {
			b.Overdue = o.Text(now)
		}
	}
	if s.Data != "" {
		h, err := backuprepo.LoadHealth(s.Data)
		if err != nil {
			// Eine kaputte health.json meldet die Seite Speicher; hier fehlen
			// dann nur die Zahlen.
			s.Log.Warn("health.json nicht lesbar", "err", err)
		} else if !h.At.IsZero() {
			b.HasStats, b.StatsAt, b.Damaged = true, h.At, h.Damaged[a.ID]
			for _, pc := range h.Stats.PCs {
				if pc.PC.String() == a.ID {
					b.Snapshots, b.Logical, b.Own, b.Shared = pc.Snapshots, pc.Logical, pc.Own, pc.Shared
				}
			}
		}
	}
	return b, nil
}

// postBackupNow: „Jetzt sichern“ für einen PC. Nur mit aktiver Sicherung
// (E21); ein schon offener Auftrag wird nicht verdoppelt.
func (s *Server) postBackupNow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	be, err := policy.BackupForAgent(r.Context(), s.Store, id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !be.Active() {
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Für diesen PC ist die Sicherung nicht eingeschaltet, oder sein Agent ist älter als %s.", protocol.MinAgentBackup))
		return
	}
	s.requestOnce(w, r, protocol.CmdBackupRun, backupRunLifetime, "sicherung")
}

// postBackupRelease gibt einen angehaltenen Lauf frei (I23): Bis zum
// nächsten Stand beginnen die Läufe des PCs ohne Höchstmenge.
func (s *Server) postBackupRelease(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	run, err := s.Store.GetBackupRun(ctx, r.PostFormValue("lauf"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && run.AgentID != id) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Lauf gibt es bei diesem PC nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	// Nur der Lauf, der noch wartet; ein älterer vor einem Stand nicht.
	halted, err := backuprun.FindHalted(ctx, s.Store)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	waiting := false
	for _, h := range halted {
		waiting = waiting || h.RunID == run.ID
	}
	if !waiting {
		s.renderError(w, r, http.StatusConflict, "Dieser Lauf ist nicht angehalten oder schon freigegeben.")
		return
	}
	if _, err := s.Store.ReleaseBackupRun(ctx, actor(r), run.ID, s.Now()); errors.Is(err, store.ErrNotHalted) {
		s.renderError(w, r, http.StatusConflict, "Dieser Lauf ist nicht angehalten oder schon freigegeben.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok=freigegeben#sicherung", http.StatusSeeOther)
}

// postBackupKeep behält den Stand eines Laufs dauerhaft (S10); das
// Aufräumen lässt ihn danach stehen. Der Grund ist freiwillig.
func (s *Server) postBackupKeep(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note := strings.TrimSpace(r.PostFormValue("grund"))
	if utf8.RuneCountInString(note) > store.MaxKeepNote || strings.ContainsFunc(note, unicode.IsControl) {
		s.renderError(w, r, http.StatusUnprocessableEntity, fmt.Sprintf("Der Grund darf höchstens %d Zeichen in einer Zeile haben.", store.MaxKeepNote))
		return
	}
	ok, err := s.Store.KeepSnapshot(r.Context(), actor(r), id, r.PostFormValue("stand"), note, s.Now())
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Stand gibt es bei diesem PC nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	msg := "behalten"
	if !ok {
		msg = "schon-behalten"
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok="+msg+"#sicherung", http.StatusSeeOther)
}

// postBackupUnkeep gibt einen dauerhaft behaltenen Stand frei, nach
// erneuter Bestätigung mit dem Passwort (I16): Danach kann ihn das nächste
// Aufräumen löschen.
func (s *Server) postBackupUnkeep(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, snap := r.PathValue("id"), r.PostFormValue("stand")
	kept, err := s.Store.KeptSnapshots(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var k store.KeptSnapshot
	for _, x := range kept {
		if x.Snapshot == snap {
			k = x
		}
	}
	if k.Snapshot == "" {
		s.renderError(w, r, http.StatusNotFound, "Dieser Stand wird bei diesem PC nicht dauerhaft behalten.")
		return
	}
	if !s.confirmPassword(w, r, "dauerhaft behaltenen Stand vom "+localTime(k.Created)+" freigeben", "/pcs/"+id+"#sicherung") {
		return
	}
	if err := s.Store.UnkeepSnapshot(ctx, actor(r), id, snap, s.Now()); errors.Is(err, store.ErrNotKept) {
		s.renderError(w, r, http.StatusNotFound, "Dieser Stand wird bei diesem PC nicht dauerhaft behalten.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok=nicht-behalten#sicherung", http.StatusSeeOther)
}
