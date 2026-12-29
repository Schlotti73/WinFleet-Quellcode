package web

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Seite Sicherung (B4): je PC Zustand, letzter Stand, Zuwachs und Status,
// oben die Ersparnis, unten der Stand der Wartung. Wie die Seite Speicher
// liest sie nur winfleet.db und backup/health.json, nie den Index.

type backupPage struct {
	Configured bool
	HasHealth  bool
	Health     backuprepo.Health
	Factor     string // Faktor der Deduplizierung
	Compress   string // Ersparnis durch Kompression
	Saved      string // eingespart insgesamt
	SavedBytes int64
	Rows       []backupPageRow
	Off        int // PCs ohne Sicherung und ohne Stände
	TooOld     int
	Tasks      []storageTask
	Wfbak      bool // tägliche .wfbak eingerichtet
	Unconfirm  bool
	VMs        []vmObject
	VMsCounted bool // VMs zählt alle Stände, nicht nur den letzten
}

type backupPageRow struct {
	ID, Name    string
	Revoked     bool
	State, Tone string // Sicherung ein, aus, Agent zu alt
	LastDone    store.BackupRun
	Duration    string
	Snapshots   int
	Own, Shared int64
	Status      string
	StatusTone  string
	Href        string // Verweis zum Status, etwa zur Freigabe
}

func runDuration(r store.BackupRun) string {
	if r.EndedAt.IsZero() || r.EndedAt.Before(r.StartedAt) {
		return "–"
	}
	d := r.EndedAt.Sub(r.StartedAt).Round(time.Minute)
	if d < time.Minute {
		return "unter 1 min"
	}
	return durationText(int(d.Minutes()))
}

func (s *Server) getBackupPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.Now()
	var v backupPage
	if s.Data != "" {
		if c, err := backuprepo.LoadConfig(s.Data); err == nil {
			v.Configured, v.Unconfirm = true, !c.Confirmed
		}
		if h, err := backuprepo.LoadHealth(s.Data); err == nil && !h.At.IsZero() {
			v.HasHealth, v.Health = true, h
			st := h.Stats
			v.Factor, v.Compress = factor(st.Logical, st.Unique), percentSaved(st.Unique, st.Stored)
			v.Saved, v.SavedBytes = percentSaved(st.Logical, st.Stored), max(st.Logical-st.Stored, 0)
		}
		if sched, err := backuprepo.LoadSchedule(s.Data); err == nil {
			v.Wfbak = sched.WfbakDir != ""
		}
		if state, err := backuprepo.LoadState(s.Data); err == nil {
			for _, t := range []struct{ task, name, every string }{
				{backuprepo.TaskWfbak, "Sicherung des Servers (.wfbak)", "täglich"},
				{backuprepo.TaskCleanup, "Aufräumen", "täglich"},
				{backuprepo.TaskSample, "Stichprobe", "alle 7 Tage"},
				{backuprepo.TaskStructure, "Struktur", "alle 30 Tage"},
			} {
				if t.task == backuprepo.TaskWfbak && !v.Wfbak {
					continue
				}
				ts := state[t.task]
				v.Tasks = append(v.Tasks, storageTask{Task: t.task, Name: t.name, Every: t.every, State: ts, Failing: ts.Error != ""})
			}
		}
	}
	d, err := policy.Load(ctx, s.Store)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	latest, done, err := s.Store.LatestBackupRuns(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	overdue, err := backuprun.FindOverdue(ctx, s.Store, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	halted, err := backuprun.FindHalted(ctx, s.Store)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	late := map[string]string{}
	for _, o := range overdue {
		late[o.AgentID] = o.Text(now)
	}
	stopped := map[string]bool{}
	for _, h := range halted {
		stopped[h.AgentID] = true
	}
	stats := map[string]int{}
	for i, p := range v.Health.Stats.PCs {
		stats[p.PC.String()] = i
	}
	for _, a := range agents {
		be := d.BackupFor(a)
		i, hasStats := stats[a.ID]
		_, hasRuns := latest[a.ID]
		if !be.Enabled && !hasStats && !hasRuns {
			if a.Status != store.StatusRevoked {
				v.Off++
			}
			continue
		}
		row := backupPageRow{ID: a.ID, Name: a.Hostname, Revoked: a.Status == store.StatusRevoked, LastDone: done[a.ID]}
		switch {
		case be.TooOld:
			row.State, row.Tone = "Agent zu alt", "t-warn"
			v.TooOld++
		case be.Enabled:
			row.State, row.Tone = "ein", "t-ok"
		default:
			row.State, row.Tone = "aus", "t-off"
		}
		if row.LastDone.ID != "" {
			row.Duration = runDuration(row.LastDone)
		}
		if hasStats {
			p := v.Health.Stats.PCs[i]
			row.Snapshots, row.Own, row.Shared = p.Snapshots, p.Own, p.Shared
		}
		last, ok := latest[a.ID]
		damaged := v.Health.Damaged[a.ID]
		switch {
		case row.Revoked:
			row.Status, row.StatusTone = "gesperrt, Stände bleiben", "t-off"
		case stopped[a.ID]:
			row.Status, row.StatusTone, row.Href = "angehalten, Freigabe nötig", "t-warn", "/pcs/"+a.ID+"#sicherung"
		case damaged > 0:
			row.Status, row.StatusTone = "beschädigte Stände", "t-err"
		case late[a.ID] != "":
			row.Status, row.StatusTone = late[a.ID], "t-warn"
		case !ok:
			row.Status, row.StatusTone = "noch kein Lauf", "t-off"
		default:
			view := backupRunView(last)
			row.Status, row.StatusTone = view.StatusText, view.Tone
			if view.ReasonText != "" && last.Status != store.BackupDone {
				row.Status += ": " + view.ReasonText
			}
		}
		v.Rows = append(v.Rows, row)
	}
	slices.SortFunc(v.Rows, func(a, b backupPageRow) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	if v.VMs, v.VMsCounted, err = s.allVMs(ctx, agents); err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "backup.html", page{Title: "Sicherung", Nav: "backup", Data: v})
}
