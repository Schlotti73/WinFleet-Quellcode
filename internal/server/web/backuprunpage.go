package web

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seite eines Sicherungslaufs (E35): die Zahlen aus dem Bericht des Agents.

type backupRunPage struct {
	PC        store.Agent
	Run       backupRunRow
	Live      []backupProgress // solange er läuft
	HasReport bool
	Report    protocol.BackupReport
	Duration  string
	Speeds    struct{ Read, Upload string }
	NotSent   int64  // gesichert, aber nicht übertragen
	Saved     string // Anteil davon
	Excluded  []protocol.BackupExcluded
}

var skipTexts = map[string]string{
	protocol.SkipUnreadable: "nicht lesbar",
	protocol.SkipEFS:        "mit EFS verschlüsselt",
	protocol.SkipReparse:    "unbekannte Art von Verweis",
	protocol.SkipBadName:    "Name nicht darstellbar",
	protocol.SkipLink:       "Ziel der Verknüpfung nicht lesbar",
	protocol.SkipHardlink:   "weiterer Name einer Datei, die fehlt",
}

var excludeSources = map[string]string{
	protocol.SourceFixed:     "fest",
	protocol.SourceMicrosoft: "Liste von Microsoft",
	protocol.SourceMarker:    "Markierungsdatei",
	protocol.SourceRule:      "Regel",
}

func textOr(m map[string]string) func(string) string {
	return func(k string) string {
		if t, ok := m[k]; ok {
			return t
		}
		return k
	}
}

// secondsText schreibt eine Dauer in Sekunden.
func secondsText(n int64) string {
	switch {
	case n <= 0:
		return "–"
	case n < 60:
		return "unter 1 min"
	}
	return durationText(int((n + 30) / 60))
}

func (s *Server) getBackupRunPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.Store.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	run, err := s.Store.GetBackupRun(ctx, r.PathValue("run"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && run.AgentID != a.ID) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Lauf gibt es bei diesem PC nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	d := backupRunPage{PC: a, Run: backupRunView(run)}
	if run.Status == store.BackupRunning {
		for _, b := range s.activeBackups(ctx, []store.Agent{a}, a.ID) {
			if b.ID == run.ID {
				d.Live = append(d.Live, b)
			}
		}
	}
	raw, err := s.Store.BackupRunReport(ctx, run.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Duration = runDuration(run)
	if len(raw) > 0 && json.Unmarshal(raw, &d.Report) == nil {
		rep := d.Report
		d.HasReport, d.Duration = true, secondsText(rep.Seconds)
		d.Speeds.Read, d.Speeds.Upload = meanSpeed(rep.Read.Bytes, rep.Seconds), meanSpeed(run.Uploaded, rep.Seconds)
		d.NotSent, d.Saved = max(rep.Saved.Bytes-run.Uploaded, 0), percentSaved(rep.Saved.Bytes, min(run.Uploaded, rep.Saved.Bytes))
		for _, e := range rep.Excluded {
			if e.Files > 0 || e.New || e.NotCounted() || e.Source == protocol.SourceRule {
				d.Excluded = append(d.Excluded, e)
			}
		}
	}
	s.render(w, r, http.StatusOK, "backup_run.html", page{Title: "Sicherungslauf " + a.Hostname, Nav: "pcs", Data: d})
}
