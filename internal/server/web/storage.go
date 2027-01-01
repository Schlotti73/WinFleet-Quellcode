package web

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seite Speicher (B4): Stand des Repositorys der Datensicherung. Sie
// liest nur Dateien im Datenordner (Einrichtung, backup/health.json,
// Zeitplan und Stand der Wartung) und öffnet den Index nie zum Ansehen;
// nur „Rückgängig“ öffnet ihn, unter der Sperre der Wartung. Pfad und
// Verschlüsselung ändert nur die Kommandozeile (I6).

// storageAudit sind die Aktionen der Liste „Letzte Wartung“.
var storageAudit = []string{"backup-repo.cleanup", "backup-repo.check", "backup-repo.request", "backup-repo.undelete", "backup-repo.copy", "backup-repo.move", "server.backup", "server.backup-failed"}

type storageView struct {
	Configured  bool
	Error       string // Einrichtung nicht lesbar
	Unconfirmed bool
	Config      backuprepo.Config
	Maint       *maintNow // laufende Wartung, sonst nil
	Problems    []notify.Problem
	Disks       []storageDisk // Zustand der Festplatten (E49)
	DisksAt     time.Time

	Reachable bool
	Free      uint64
	Total     uint64
	FreePct   int
	SpaceTone string

	HasHealth bool
	Health    backuprepo.Health
	Names     int64 // Größe des Index der Dateinamen (I25), 0: keiner
	NamesLeft int   // Stände, die noch fehlen
	Tiles     []tile
	PCs       []storagePC
	Revoked   int64 // nur von gesperrten PCs genutzt
	Deleted   []storageDeleted
	Damaged   []storageDamaged
	Copies    []storageCopy
	History   historyView

	Schedule backuprepo.Schedule
	Tasks    []storageTask
	Mail     string // Empfänger, leer ohne Mail
	Recent   []store.AuditEntry
}

type storagePC struct {
	Name, ID  string
	Revoked   bool
	Gone      bool // PC gelöscht, nur noch seine Stände (I19)
	Snapshots int
	Logical   int64
	Own       int64
	Shared    int64
}

type storageDeleted struct {
	ID, PC  string
	Created time.Time
	Deleted time.Time
	Purge   time.Time // frühestens dann sind die Chunks weg
	Size    int64
}

type storageDamaged struct {
	ID, PC  string
	Missing int
	Found   time.Time
}

type storageCopy struct {
	backuprepo.CopyInfo
	Stale bool
}

type storageTask struct {
	Task    string
	Name    string
	Every   string
	State   backuprepo.TaskState
	Failing bool
	// Per Knopf anzufordern (B4); Requested ist eine offene Anforderung.
	CanRequest bool
	Requested  *backuprepo.Request
	Running    bool // läuft gerade
}

// maintNow ist die laufende Wartung für die Anzeige.
type maintNow struct {
	Step  string // was gerade geschieht
	Began time.Time
	task  string
}

// maintenance liefert die laufende Wartung des Repositorys, sonst nil.
func (s *Server) maintenance() *maintNow {
	a, ok := s.Maintenance.Get()
	if !ok {
		return nil
	}
	return &maintNow{Step: map[string]string{
		backuprepo.StepOpen:      "Index öffnen",
		backuprepo.TaskCleanup:   "Aufräumen",
		backuprepo.TaskSample:    "Stichprobe prüfen",
		backuprepo.TaskStructure: "Struktur prüfen",
		backuprepo.StepHealth:    "Kennzahlen berechnen",
	}[a.Step], Began: a.Began, task: a.Step}
}

// Example ist der Name eines PCs für die Beispiele bei den Befehlen, sonst
// ein erfundener.
func (v storageView) Example(i int) string {
	n := 0
	for _, p := range v.PCs {
		if p.Gone || strings.ContainsAny(p.Name, " \"'") {
			continue
		}
		if n == i {
			return p.Name
		}
		n++
	}
	return []string{"BUERO-01", "BUERO-02"}[i]
}

func (s *Server) getStorage(w http.ResponseWriter, r *http.Request) {
	v, err := s.loadStorage(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "storage.html", page{Title: "Speicher", Nav: "storage", Message: storageFlash(r), Data: v})
}

func storageFlash(r *http.Request) string {
	switch r.URL.Query().Get("ok") {
	case "zurueckgeholt":
		return "Stand zurückgeholt. Die Aufbewahrungsregel kann ihn beim nächsten Aufräumen erneut löschen; dauerhaft behalten lässt er sich mit B4."
	case "angefordert":
		return "Angefordert. Der Dienst beginnt gleich; das Ergebnis steht danach in der Tabelle und unter „Letzte Wartung“. Bei einem großen Repository dauert die Struktur lange."
	case "schon-angefordert":
		return "Schon angefordert; der Dienst beginnt gleich."
	}
	if n, ok := strings.CutPrefix(r.URL.Query().Get("ok"), "pc-geloescht-"); ok {
		if _, err := strconv.Atoi(n); err == nil {
			return n + " Stände in der Karenz. Bis zum endgültigen Löschen lässt sich jeder unten mit „Rückgängig“ zurückholen; danach gibt das Aufräumen den Platz frei."
		}
	}
	return ""
}

// postStorageTask fordert Aufräumen oder Prüfung beim Dienst an (B4). Die
// Wartung führt sie aus, unter ihrer Sperre und mit Audit-Log; das
// Webinterface öffnet das Repository dafür nicht.
func (s *Server) postStorageTask(w http.ResponseWriter, r *http.Request) {
	if s.Data == "" {
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
		return
	}
	c, err := backuprepo.LoadConfig(s.Data)
	if err != nil || !c.Confirmed {
		s.renderError(w, r, http.StatusConflict, textStorageNone)
		return
	}
	task := r.PostFormValue("aufgabe")
	ok, err := backuprepo.RequestTask(s.Data, task, actor(r).User, s.Now())
	if err != nil && !slices.Contains(backuprepo.Requestable, task) {
		s.renderError(w, r, http.StatusBadRequest, "Diese Aufgabe gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !ok {
		http.Redirect(w, r, "/speicher?ok=schon-angefordert#wartung", http.StatusSeeOther)
		return
	}
	if err := s.Store.Record(r.Context(), actor(r), "backup-repo.request", c.Path, "angefordert: "+task, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.MaintenanceWake != nil {
		s.MaintenanceWake()
	}
	http.Redirect(w, r, "/speicher?ok=angefordert#wartung", http.StatusSeeOther)
}

func (s *Server) loadStorage(r *http.Request) (storageView, error) {
	ctx := r.Context()
	now := s.Now()
	var v storageView
	if s.Data == "" {
		return v, nil
	}
	if err := v.loadDisks(s.Data, now); err != nil {
		s.Log.Warn("Speicher: Zustand der Festplatten", "err", err) // steht auch in den Befunden
	}
	c, err := backuprepo.LoadConfig(s.Data)
	switch {
	case errors.Is(err, backuprepo.ErrNotConfigured):
		return v, nil
	case err != nil:
		v.Error = err.Error()
		return v, nil
	}
	v.Configured, v.Config, v.Unconfirmed = true, c, !c.Confirmed
	v.Maint = s.maintenance()

	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return v, err
	}
	byID := map[string]store.Agent{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	name := func(id string) string {
		if a, ok := byID[id]; ok && a.Hostname != "" {
			return a.Hostname
		}
		return "PC " + id[:min(8, len(id))]
	}
	h, err := backuprepo.LoadHealth(s.Data)
	if err != nil {
		return v, err
	}
	// Von selbst nachgeladen (static/refresh.js) fragt die Seite die
	// Sicherungsplatte höchstens alle problemTTL, sonst hielte eine offene
	// Seite sie wach. Nach Lauf, Aufräumen und Prüfung (neuer Stand der
	// Zahlen) gleich, dann ist die Platte ohnehin an.
	fresh := !background(r) || s.space.newHealth(h.At)
	v.Problems = s.backupProblems(now, name, fresh)

	if free, total := s.space.get(c.Path, now, h.At, fresh); total > 0 {
		v.Reachable, v.Free, v.Total = true, free, total
		ratio := float64(free) / float64(total)
		v.FreePct = int(ratio*100 + 0.5)
		switch {
		case ratio < backuprepo.SpaceFull:
			v.SpaceTone = "t-err"
		case ratio < backuprepo.SpaceLow:
			v.SpaceTone = "t-warn"
		default:
			v.SpaceTone = "t-ok"
		}
	}
	for _, p := range v.Problems {
		if p.Key == "repo.missing" {
			v.Reachable = false
		}
	}

	v.HasHealth, v.Health = !h.At.IsZero(), h
	if x := s.files(r.Context()); x != nil {
		defer x.Close()
		for _, f := range []string{"", "-wal"} { // Neues steht zuerst nur im WAL
			if fi, err := os.Stat(fileindex.Path(s.Data) + f); err == nil {
				v.Names += fi.Size()
			}
		}
		if _, v.NamesLeft, err = x.Next(r.Context()); err != nil {
			s.Log.Warn("Index der Dateinamen", "err", err) // die Seite geht auch ohne
		}
	}
	points, err := s.Store.StorageHistory(ctx, false)
	if err != nil {
		return v, err
	}
	// Messpunkte eines früheren Repositorys bleiben nur in der CSV.
	points = slices.DeleteFunc(points, func(p store.StoragePoint) bool { return p.At.Before(c.Created) })
	v.History = buildHistory(points, historyDays(r), now)
	st := h.Stats
	v.Tiles = []tile{
		{"Belegt", size(int64(v.Total - v.Free)), fmt.Sprintf("von %s, %d %% frei", size(int64(v.Total)), v.FreePct), ""},
		{"Daten in allen Ständen", size(st.Logical), fmt.Sprintf("%d Stände", st.Snapshots), ""},
		{"Deduplizierung", factor(st.Logical, st.Unique), "nach Deduplizierung " + size(st.Unique), ""},
		{"Gespeichert", size(st.Stored), "Kompression " + percentSaved(st.Unique, st.Stored) + ", eingespart " + percentSaved(st.Logical, st.Stored), ""},
	}
	if !v.Reachable {
		v.Tiles[0] = tile{"Belegt", "–", "Repository nicht erreichbar", ""}
	}
	for _, p := range st.PCs {
		id := p.PC.String()
		a := byID[id]
		_, known := byID[id]
		row := storagePC{Name: name(id), ID: id, Revoked: a.Status == store.StatusRevoked, Gone: !known, Snapshots: p.Snapshots, Logical: p.Logical, Own: p.Own, Shared: p.Shared}
		if row.Revoked || row.Gone {
			v.Revoked += p.Own
		}
		v.PCs = append(v.PCs, row)
	}
	slices.SortFunc(v.PCs, func(a, b storagePC) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	for _, d := range h.Deleted {
		v.Deleted = append(v.Deleted, storageDeleted{ID: d.ID.String(), PC: name(d.PC.String()), Created: d.Created, Deleted: d.Deleted, Purge: d.Deleted.Add(repo.DefaultGrace), Size: d.Size})
	}
	slices.SortFunc(v.Deleted, func(a, b storageDeleted) int { return b.Deleted.Compare(a.Deleted) })
	for _, d := range h.DamagedList {
		v.Damaged = append(v.Damaged, storageDamaged{ID: d.ID.String(), PC: name(d.PC.String()), Missing: d.Missing, Found: d.Found})
	}
	for _, k := range c.Copies {
		v.Copies = append(v.Copies, storageCopy{CopyInfo: k, Stale: now.Sub(k.Last) >= backuprepo.CopyOverdue})
	}

	if v.Schedule, err = backuprepo.LoadSchedule(s.Data); err != nil {
		return v, err
	}
	state, err := backuprepo.LoadState(s.Data)
	if err != nil {
		return v, err
	}
	reqs, err := backuprepo.Requests(s.Data)
	if err != nil {
		return v, err
	}
	for _, t := range []struct{ task, name, every string }{
		{backuprepo.TaskWfbak, "Sicherung des Servers (.wfbak)", "täglich"},
		{backuprepo.TaskCleanup, "Aufräumen", "täglich"},
		{backuprepo.TaskSample, "Stichprobe", "alle 7 Tage"},
		{backuprepo.TaskStructure, "Struktur", "alle 30 Tage"},
		{backuprepo.TaskDisks, "Festplatten", "täglich"},
	} {
		if t.task == backuprepo.TaskWfbak && v.Schedule.WfbakDir == "" || t.task == backuprepo.TaskDisks && !backuprepo.DisksSupported {
			continue
		}
		ts := state[t.task]
		task := storageTask{Task: t.task, Name: t.name, Every: t.every, State: ts, Failing: ts.Error != "",
			CanRequest: t.task != backuprepo.TaskWfbak && c.Confirmed,
			Running:    v.Maint != nil && v.Maint.task == t.task}
		if q, ok := reqs[t.task]; ok {
			task.Requested = &q
		}
		v.Tasks = append(v.Tasks, task)
	}
	if mc, err := notify.LoadConfig(s.Data); err == nil {
		v.Mail = strings.Join(mc.To, ", ")
	}
	if v.Recent, err = s.Store.AuditFor(ctx, storageAudit, 12); err != nil {
		return v, err
	}
	return v, nil
}

// problemCache hält die Befunde der Datensicherung für die Übersicht, die
// sich jede Minute neu lädt: Jede Abfrage liest die Kennungsdatei im
// Repository und hielte eine externe Platte sonst ständig wach.
type problemCache struct {
	mu   sync.Mutex
	at   time.Time
	list []notify.Problem
}

const problemTTL = 5 * time.Minute

// spaceCache hält den Platz auf dem Laufwerk des Repositorys für das
// Nachladen der Seite Speicher.
type spaceCache struct {
	mu          sync.Mutex
	path        string
	at, health  time.Time // gemessen; Stand der Zahlen dabei
	free, total uint64    // total 0: nicht erreichbar
}

// diskSpace ist backuprepo.DiskSpace, im Test ersetzbar.
var diskSpace = backuprepo.DiskSpace

// newHealth meldet, ob die Zahlen seit der letzten Messung neu sind.
func (c *spaceCache) newHealth(at time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.health.Equal(at)
}

// get liefert den Platz, mit fresh immer neu, sonst höchstens problemTTL alt.
func (c *spaceCache) get(path string, now, health time.Time, fresh bool) (free, total uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fresh || path != c.path || c.at.IsZero() || now.Sub(c.at) >= problemTTL || now.Before(c.at) {
		f, t, err := diskSpace(path)
		if err != nil {
			f, t = 0, 0
		}
		c.path, c.at, c.health, c.free, c.total = path, now, health, f, t
	}
	return c.free, c.total
}

// backupProblems liefert die Befunde (backuprepo.Problems), mit fresh
// immer neu, sonst höchstens problemTTL alt.
func (s *Server) backupProblems(now time.Time, name func(string) string, fresh bool) []notify.Problem {
	if s.Data == "" {
		return nil
	}
	c := &s.problems
	c.mu.Lock()
	defer c.mu.Unlock()
	if fresh || c.at.IsZero() || now.Sub(c.at) >= problemTTL || now.Before(c.at) {
		c.list, c.at = backuprepo.Problems(s.Data, now, name), now
	}
	return c.list
}

// backupIssues macht aus den Befunden Einträge für „Braucht
// Aufmerksamkeit“. Die überfällige .wfbak fehlt: Sie meldet schon
// serverBackupIssue.
func backupIssues(ps []notify.Problem) []issue {
	var out []issue
	for _, p := range ps {
		if p.Key == "wfbak" {
			continue
		}
		is := issue{rank: 2, Kind: "Datensicherung", Tone: "t-warn", PC: "Server", Text: p.Text, Href: "/speicher", Link: "Speicher"}
		if strings.HasPrefix(p.Key, "disk") || p.Key == "task."+backuprepo.TaskDisks {
			is.Kind = "Festplatte"
		}
		if p.Key == "repo.missing" || p.Key == "repo.space.full" || strings.HasPrefix(p.Key, "damaged:") || strings.HasPrefix(p.Key, "disk.bad.") {
			is.rank, is.Tone = 1, "t-err"
		}
		if p.PC != "" {
			is.PC = p.PC
		}
		out = append(out, is)
	}
	return out
}

// postUndelete holt einen Stand aus der Karenz zurück.
func (s *Server) postUndelete(w http.ResponseWriter, r *http.Request) {
	id, err := backup.ParseID(r.PostFormValue("id"))
	if err != nil || s.Data == "" {
		s.renderError(w, r, http.StatusBadRequest, textStorageBadID)
		return
	}
	ctx := r.Context()
	var snap repo.Snapshot
	var again int
	var undoErr error
	err = s.writeRepo(ctx, func(rs *repo.Store) error {
		snap, again, undoErr = backuprepo.Undelete(ctx, rs, id, func(pc backup.ID) ([]string, error) { return s.Store.RemovedPaths(ctx, pc.String()) })
		if undoErr != nil && snap.ID == (backup.ID{}) {
			return undoErr
		}
		if herr := backuprepo.UpdateHealth(ctx, s.Data, rs, s.Now()); herr != nil {
			s.Log.Warn("Speicher: Stand nicht gespeichert", "err", herr)
		}
		detail := fmt.Sprintf("Stand %s von PC %s", snap.ID, snap.PC)
		if again > 0 {
			detail += fmt.Sprintf("; %d entfernte Pfade darin erneut entfernt (I20)", again)
		}
		if undoErr != nil {
			detail += "; Fehler: " + undoErr.Error()
		}
		return s.Store.Record(ctx, actor(r), "backup-repo.undelete", rs.Repo.Root(), detail, s.Now())
	})
	if errors.Is(err, repo.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, textStorageGone)
		return
	}
	if s.repoError(w, r, err) {
		return
	}
	if err = undoErr; err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/speicher?ok=zurueckgeholt", http.StatusSeeOther)
}

// size schreibt eine Größe deutsch mit Komma: 212,4 GB.
func size(n int64) string {
	units := []string{"Byte", "KB", "MB", "GB", "TB"}
	f, i := float64(n), 0
	for f >= 1000 && i < len(units)-1 {
		f /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d Byte", n)
	}
	return strings.Replace(fmt.Sprintf("%.1f %s", f, units[i]), ".", ",", 1)
}

// factor ist der Faktor der Deduplizierung, etwa 24×.
func factor(logical, unique int64) string {
	if unique <= 0 || logical <= 0 {
		return "–"
	}
	f := float64(logical) / float64(unique)
	if f >= 10 {
		return fmt.Sprintf("%.0f×", f)
	}
	return strings.Replace(fmt.Sprintf("%.1f×", f), ".", ",", 1)
}

// percentSaved ist die Ersparnis von from zu to in Prozent.
func percentSaved(from, to int64) string {
	if from <= 0 {
		return "–"
	}
	return fmt.Sprintf("%.0f %%", 100*(1-float64(to)/float64(from)))
}
