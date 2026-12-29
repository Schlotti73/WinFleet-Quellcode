package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seite Analyse (E45): backup-repo analyze im Webinterface. Die Auswertung
// läuft im Hintergrund über readRepo, also auch neben Sicherungen; die Seite
// liest nur den gespeicherten Bericht und öffnet das Repository nie.

// analysisRun ist die laufende Auswertung, höchstens eine zugleich.
type analysisRun struct {
	mu    sync.Mutex
	pcs   []string // Auswahl der laufenden
	since time.Time
	// failed sind Meldungen der letzten gescheiterten je Auswahl, bis zum
	// nächsten Versuch.
	failed map[string]string
}

const (
	analysisTimeout = 2 * time.Hour
	analysisTop     = 20 // Zeilen je Tabelle auf der Seite
)

type analysisChoice struct {
	ID, Name string
}

type analysisPage struct {
	Configured bool
	Choices    []analysisChoice // PCs mit Stand
	A, B       string           // Auswahl im Formular
	Running    string           // Text der laufenden Auswahl
	Since      time.Time
	Failed     string
	Key        string
	Report     *backuprepo.Report
	Stands     []analysisStand
	Usage      []analysisUsage
	Stored     []analysisStored
	Top        int
	names      func(string) string
}

type analysisUsage struct {
	Name string
	repo.PCUsage
}

type analysisStand struct {
	Name string
	backuprepo.ReportPC
	Tables []analysisTable
}

type analysisTable struct {
	Title string
	Rows  []backuprepo.Group
	More  int
}

type analysisStored struct {
	Key, Label string
	At         time.Time
	On         bool
}

// Took ist die Dauer als Text.
func (p analysisPage) Took() string {
	if p.Report.Took < time.Second {
		return "unter 1 s"
	}
	return duration(p.Report.Took)
}

func (p analysisPage) label(pcs []string) string {
	if len(pcs) == 0 {
		return "alle PCs"
	}
	var out []string
	for _, id := range pcs {
		out = append(out, p.names(id))
	}
	return strings.Join(out, " und ")
}

// analysisNames liefert Namen der PCs, bei gelöschten die ID.
func (s *Server) analysisNames(ctx context.Context) (func(string) string, error) {
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, a := range agents {
		names[a.ID] = a.Hostname
	}
	return func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return "PC " + id[:min(8, len(id))]
	}, nil
}

func (s *Server) loadAnalysis(r *http.Request) (analysisPage, error) {
	p := analysisPage{Top: analysisTop}
	var err error
	if p.names, err = s.analysisNames(r.Context()); err != nil || s.Data == "" {
		return p, err
	}
	if c, err := backuprepo.LoadConfig(s.Data); err != nil || !c.Confirmed {
		return p, nil
	}
	p.Configured = true
	h, err := backuprepo.LoadHealth(s.Data)
	if err != nil {
		return p, err
	}
	for _, x := range h.Stats.PCs {
		if x.Snapshots > 0 {
			p.Choices = append(p.Choices, analysisChoice{x.PC.String(), p.names(x.PC.String())})
		}
	}
	slices.SortFunc(p.Choices, func(a, b analysisChoice) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	stored, err := backuprepo.Reports(s.Data)
	if err != nil {
		return p, err
	}
	p.Key = r.URL.Query().Get("wahl")
	s.analysis.mu.Lock()
	if !s.analysis.since.IsZero() {
		p.Running, p.Since = p.label(s.analysis.pcs), s.analysis.since
	}
	if p.Key == "" && len(stored) > 0 {
		p.Key = stored[0].Key
	}
	p.Failed = s.analysis.failed[p.Key]
	s.analysis.mu.Unlock()
	for _, x := range stored {
		p.Stored = append(p.Stored, analysisStored{Key: url.QueryEscape(x.Key), Label: p.label(x.PCs), At: x.At, On: x.Key == p.Key})
	}
	rep, err := backuprepo.LoadReport(s.Data, p.Key)
	if errors.Is(err, repo.ErrNotFound) {
		return p, nil
	} else if err != nil {
		return p, err
	}
	p.Report = &rep
	if len(rep.PCs) > 0 {
		p.A = rep.PCs[0]
	}
	if len(rep.PCs) > 1 {
		p.B = rep.PCs[1]
	}
	for _, u := range rep.Usage {
		p.Usage = append(p.Usage, analysisUsage{p.names(u.PC.String()), u})
	}
	slices.SortFunc(p.Usage, func(a, b analysisUsage) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	for _, x := range rep.Stands {
		st := analysisStand{Name: p.names(x.PC), ReportPC: x}
		for _, t := range []analysisTable{{Title: "Größte Ordner", Rows: x.Folders}, {Title: "Ordner mit den meisten gemeinsamen Daten", Rows: x.Shared}, {Title: "Dateiarten", Rows: x.Types}} {
			if len(t.Rows) == 0 {
				continue
			}
			if len(t.Rows) > analysisTop {
				t.Rows, t.More = t.Rows[:analysisTop], len(t.Rows)-analysisTop
			}
			st.Tables = append(st.Tables, t)
		}
		p.Stands = append(p.Stands, st)
	}
	return p, nil
}

func (s *Server) getAnalysis(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadAnalysis(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	msg := ""
	if r.URL.Query().Get("ok") == "schon" {
		msg = "Es läuft schon eine Auswertung. Starten Sie die nächste, wenn sie fertig ist."
	}
	s.render(w, r, http.StatusOK, "analysis.html", page{Title: "Analyse", Nav: "storage", Message: msg, Data: p})
}

// postAnalysis startet eine Auswertung. Sie ändert nichts und steht wie der
// Befehl nicht im Audit-Log.
func (s *Server) postAnalysis(w http.ResponseWriter, r *http.Request) {
	if c, err := backuprepo.LoadConfig(s.Data); s.Data == "" || err != nil || !c.Confirmed {
		s.renderError(w, r, http.StatusConflict, textStorageNone)
		return
	}
	var pcs []backup.ID
	var ids []string
	for _, f := range []string{"pc", "pc2"} {
		v := r.PostFormValue(f)
		if v == "" || slices.Contains(ids, v) {
			continue
		}
		id, err := backup.ParseID(v)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Diesen PC gibt es nicht.")
			return
		}
		pcs, ids = append(pcs, id), append(ids, id.String())
	}
	key := backuprepo.ReportKey(ids)
	ok := ""
	if !s.startAnalysis(pcs, ids, key, actor(r).User) {
		ok = "ok=schon&"
	}
	http.Redirect(w, r, "/speicher/analyse?"+ok+"wahl="+url.QueryEscape(key), http.StatusSeeOther)
}

func (s *Server) startAnalysis(pcs []backup.ID, ids []string, key, user string) bool {
	a := &s.analysis
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.since.IsZero() {
		return false
	}
	start := s.Now()
	a.pcs, a.since = ids, start
	delete(a.failed, key)
	base := s.Background
	if base == nil {
		base = context.Background()
	}
	go func() {
		ctx, cancel := context.WithTimeout(base, analysisTimeout)
		defer cancel()
		began := time.Now()
		err := s.analyze(ctx, pcs, start, began, user)
		a.mu.Lock()
		a.pcs, a.since = nil, time.Time{}
		if err != nil {
			s.Log.Warn("Analyse", "auswahl", key, "err", err)
			if a.failed == nil {
				a.failed = map[string]string{}
			}
			a.failed[key] = analysisError(err)
		}
		a.mu.Unlock()
		if s.Live != nil {
			s.Live.PublishAll()
		}
	}()
	return true
}

func analysisError(err error) string {
	var be *backuprun.Error
	if errors.Is(err, backuprepo.ErrBusy) || (errors.As(err, &be) && be.Status == http.StatusConflict) {
		return textStorageBusy
	}
	return "Die Auswertung ist gescheitert: " + err.Error()
}

func (s *Server) analyze(ctx context.Context, pcs []backup.ID, at, began time.Time, user string) error {
	var rep backuprepo.Report
	err := s.readRepo(ctx, func(rs *repo.Store) error {
		var err error
		rep, err = backuprepo.BuildReport(ctx, rs, pcs)
		return err
	})
	if err != nil {
		return err
	}
	for i := range rep.Stands {
		if err := s.addExcluded(ctx, &rep.Stands[i]); err != nil {
			return err
		}
	}
	rep.At, rep.By, rep.Took = at, user, time.Since(began).Round(100*time.Millisecond)
	return backuprepo.SaveReport(s.Data, rep)
}

// addExcluded ergänzt, was der letzte Lauf mit Stand ausgenommen hat.
func (s *Server) addExcluded(ctx context.Context, p *backuprepo.ReportPC) error {
	run, err := s.Store.LastBackupDone(ctx, p.PC)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	b, err := s.Store.BackupRunReport(ctx, run.ID)
	if err != nil || len(b) == 0 {
		return err
	}
	var rep protocol.BackupReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return fmt.Errorf("Bericht des Laufs %s: %w", run.ID, err)
	}
	backuprepo.SortExcluded(rep.Excluded)
	p.ExcludedAt, p.Excluded = run.StartedAt, rep.Excluded
	return nil
}

func (s *Server) getAnalysisCSV(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("wahl")
	rep, err := backuprepo.LoadReport(s.Data, key)
	if errors.Is(err, repo.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Zu dieser Auswahl gibt es keine Auswertung.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	name, err := s.analysisNames(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "winfleet-analyse-"+rep.At.Local().Format("20060102-1504")+".csv"))
	w.Write([]byte("\ufeff")) // damit Excel die Umlaute erkennt
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	cw.Write([]string{"Tabelle", "PC", "Zeile", "Dateien", "Größe", "nur dieser PC", "nur dieser PC, gespeichert", "gemeinsam", "gemeinsam, gespeichert"})
	row := func(table, pc, line, files, size string, own, shared repo.Amount) {
		cw.Write([]string{table, csvSafe(pc), csvSafe(line), files, size, n(own.Raw), n(own.Stored), n(shared.Raw), n(shared.Stored)})
	}
	for _, u := range rep.Usage {
		row("Je PC, alle Stände", name(u.PC.String()), "", "", "", u.Own, u.Shared)
	}
	for _, l := range rep.Levels {
		cw.Write([]string{"Genutzt von so vielen PCs", "", strconv.Itoa(l.PCs), "", n(l.Raw), "", "", "", n(l.Stored)})
	}
	for _, p := range rep.Stands {
		pc := name(p.PC)
		for _, t := range []struct {
			title string
			rows  []backuprepo.Group
		}{{"Letzter Stand", []backuprepo.Group{p.Total}}, {"Dateien bis 128 KiB", []backuprepo.Group{p.Small}}, {"Ordner", p.Folders}, {"Dateiart", p.Types}} {
			for _, g := range t.rows {
				row(t.title, pc, g.Name, n(g.Files), n(g.Size), g.Own, g.Shared)
			}
		}
		for _, e := range p.Excluded {
			files, size := n(e.Files), n(e.Bytes)
			if e.NotCounted() {
				files, size = "", ""
			}
			cw.Write([]string{"Ausgenommen", csvSafe(pc), csvSafe(e.Label), files, size, "", "", "", ""})
		}
	}
	if m := rep.Match; m != nil {
		for _, x := range matchRows(*m) {
			cw.Write([]string{"Gleiche Pfade", csvSafe(name(rep.PCs[0]) + " und " + name(rep.PCs[1])), x.What, n(x.Files), n(x.Size), "", "", "", ""})
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.Log.Warn("Analyse als CSV", "err", err)
	}
}

type matchRow struct {
	What string
	backuprepo.Count
}

func matchRows(m backuprepo.PathMatch) []matchRow {
	return []matchRow{{"gleicher Inhalt", m.Same}, {"gleiche Größe, anderer Inhalt", m.SameSize}, {"andere Größe", m.Different}}
}
