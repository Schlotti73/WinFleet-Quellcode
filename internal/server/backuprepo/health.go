package backuprepo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
)

// HealthFile hält Stand und Befunde des Repositorys außerhalb des Index
// fest, damit Benachrichtigung und Webinterface ihn nicht öffnen müssen und
// so nie der Wartung in die Quere kommen. Wer aufräumt, prüft oder einen
// Stand zurückholt, schreibt ihn danach (UpdateHealth).
const HealthFile = "backup/health.json"

// Schwellen der Benachrichtigung (I15, I8, I9).
const (
	SpaceLow     = 0.15               // wenig Platz
	SpaceFull    = 0.05               // ab hier lehnt der Server neue Sicherungen ab
	WfbakOverdue = 48 * time.Hour     // .wfbak überfällig, wie die Warnung aus v1
	CopyOverdue  = 7 * 24 * time.Hour // zweite Kopie veraltet
	TaskFailing  = 24 * time.Hour     // Aufräumen oder Prüfung schlägt so lange fehl
)

// Health ist der Stand des Repositorys beim letzten Schreiben.
type Health struct {
	At      time.Time      `json:"at"`
	Damaged map[string]int `json:"damaged,omitempty"` // beschädigte Stände je PC (Hex-ID)

	Stats       repo.Stats             `json:"stats"`
	Pending     repo.Pending           `json:"pending"` // wartet in der Karenz
	Packs       int                    `json:"packs"`
	Plain       int                    `json:"plain"` // unverschlüsselte Packs (S13)
	Blobs       int                    `json:"blobs"`
	IndexSize   int64                  `json:"index_size"`
	LastSample  time.Time              `json:"last_sample,omitzero"`
	LastStruct  time.Time              `json:"last_struct,omitzero"`
	DamagedList []repo.DamagedSnapshot `json:"damaged_list,omitempty"`
	Deleted     []DeletedInfo          `json:"deleted,omitempty"`
}

// DeletedInfo ist ein Stand in der Karenz.
type DeletedInfo struct {
	ID      backup.ID `json:"id"`
	PC      backup.ID `json:"pc"`
	Created time.Time `json:"created"`
	Deleted time.Time `json:"deleted"`
	Size    int64     `json:"size"`
}

// LoadHealth liest die Befunde, ohne Datei keine.
func LoadHealth(data string) (Health, error) {
	var h Health
	b, err := os.ReadFile(p(data, HealthFile))
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return Health{}, fmt.Errorf("%s: %w", HealthFile, err)
	}
	return h, nil
}

// UpdateHealth schreibt die Befunde aus dem Index und gleicht den Index der
// Dateinamen ab: Gelöschte Stände verschwinden damit auch dort (I25).
func UpdateHealth(ctx context.Context, data string, s *repo.Store, now time.Time) error {
	damaged, err := s.DamagedSnapshots(ctx)
	if err != nil {
		return err
	}
	h := Health{At: now, DamagedList: damaged}
	for _, d := range damaged {
		if h.Damaged == nil {
			h.Damaged = map[string]int{}
		}
		h.Damaged[d.PC.String()]++
	}
	if h.Stats, err = s.Stats(ctx); err != nil {
		return err
	}
	if h.Pending, err = s.PendingDeletion(ctx); err != nil {
		return err
	}
	if h.Packs, h.Plain, h.Blobs, err = s.Counts(ctx); err != nil {
		return err
	}
	if h.LastSample, h.LastStruct, err = s.LastChecks(ctx); err != nil {
		return err
	}
	deleted, err := s.DeletedSnapshots(ctx)
	if err != nil {
		return err
	}
	for _, d := range deleted {
		h.Deleted = append(h.Deleted, DeletedInfo{ID: d.ID, PC: d.PC, Created: d.Created, Deleted: d.Deleted, Size: d.Size})
	}
	if fi, err := os.Stat(p(data, IndexFile)); err == nil {
		h.IndexSize = fi.Size()
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return errors.Join(writeFile(p(data, HealthFile), append(b, '\n')), syncNames(ctx, data, s))
}

// Problems sammelt, worüber eine Mail gehen soll (I15). pcName macht aus
// der Hex-ID eines PCs seinen Namen. Die Texte enthalten keine Pfade.
//
// „Sicherung überfällig“ je PC kommt mit den Upload-Pfaden (B2).
func Problems(data string, now time.Time, pcName func(id string) string) []notify.Problem {
	var out []notify.Problem
	add := func(key, text, pc string) { out = append(out, notify.Problem{Key: key, Text: text, PC: pc}) }

	sched, err := LoadSchedule(data)
	if err != nil {
		add("schedule", "Zeitplan der Wartung nicht lesbar", "")
	}
	state, err := LoadState(data)
	if err != nil {
		add("state", "Stand der Wartung nicht lesbar", "")
	}
	failing := func(task string) (time.Time, bool) {
		ts := state[task]
		return ts.Failing, !ts.Failing.IsZero() && now.Sub(ts.Failing) >= TaskFailing
	}

	if sched.WfbakDir != "" {
		ts := state[TaskWfbak]
		since := ts.Success
		if since.IsZero() {
			since = ts.Failing
		}
		if !since.IsZero() && now.Sub(since) >= WfbakOverdue {
			add("wfbak", "Die tägliche Sicherung des Servers (.wfbak) ist überfällig", "")
		}
	}

	// Die Festplatten zählen auch ohne Repository: Dort liegt der Server.
	if dp, err := DiskProblems(data, now); err != nil {
		add("disks", "Zustand der Festplatten nicht lesbar", "")
	} else {
		out = append(out, dp...)
	}
	if since, ok := failing(TaskDisks); ok {
		add("task."+TaskDisks, "Die Prüfung der Festplatten schlägt seit "+since.Local().Format("02.01.2006 15:04")+" fehl", "")
	}

	c, err := LoadConfig(data)
	if errors.Is(err, ErrNotConfigured) {
		return out
	}
	if err != nil {
		add("repo.config", "Einrichtung der Datensicherung nicht lesbar", "")
		return out
	}
	if !c.Confirmed {
		return out // Einrichtung offen, der Admin ist gerade dabei
	}
	if _, err := openRepo(data, c); err != nil {
		add("repo.missing", "Das Repository der Datensicherung fehlt oder hat die falsche Kennung", "")
		return out
	}
	if free, total, err := DiskSpace(c.Path); err == nil && total > 0 {
		ratio := float64(free) / float64(total)
		pct := fmt.Sprintf("%.0f %% frei", ratio*100)
		if ratio < SpaceLow {
			add("repo.space.low", "Wenig Platz im Repository der Datensicherung, "+pct, "")
		}
		if ratio < SpaceFull {
			add("repo.space.full", "Kaum Platz im Repository der Datensicherung, "+pct+"; neue Sicherungen werden abgelehnt", "")
		}
	}
	if since, ok := failing(TaskCleanup); ok {
		add("task.cleanup", "Das Aufräumen der Datensicherung schlägt seit "+since.Local().Format("02.01.2006 15:04")+" fehl", "")
	}
	for _, task := range []string{TaskSample, TaskStructure} {
		if since, ok := failing(task); ok {
			add("task."+task, "Die Prüfung der Datensicherung schlägt seit "+since.Local().Format("02.01.2006 15:04")+" fehl", "")
		}
	}
	h, err := LoadHealth(data)
	if err != nil {
		add("health", "Befunde der Prüfung nicht lesbar", "")
	}
	for _, pc := range slices.Sorted(maps.Keys(h.Damaged)) {
		add("damaged:"+pc, fmt.Sprintf("Die Prüfung hat beschädigte Stände gefunden (%d)", h.Damaged[pc]), pcName(pc))
	}
	for _, k := range c.Copies {
		if now.Sub(k.Last) >= CopyOverdue {
			add("copy:"+k.Path, "Die zweite Kopie der Datensicherung ist älter als 7 Tage", "")
		}
	}
	return out
}
