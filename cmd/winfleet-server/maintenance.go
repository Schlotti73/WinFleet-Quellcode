package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// serviceActor steht im Audit-Log für alles, was der Dienst von sich aus
// tut.
var serviceActor = store.Actor{User: "dienst"}

// maintenanceTick: so oft schaut der Dienst, ob eine Aufgabe fällig ist.
const maintenanceTick = 5 * time.Minute

// maintenanceLoop führt die Wartung aus (I8, S10, S11): täglich .wfbak,
// Aufräumen und alte Agent-Versionen, wöchentlich Stichprobe, monatlich
// Struktur, dazu täglich den Zustand der Festplatten (E49). Verpasste Termine holt sie nach, Fehlschläge versucht sie
// stündlich erneut. Danach hält sie den Messpunkt des Tages fest
// (recordHistory), und es geht, wenn eingerichtet, eine Mail über neue und
// behobene Probleme (I15).
// webURL ist die Adresse des Webinterface für den Link in der Mail. Über
// wake weckt das Webinterface die Wartung nach einer Anforderung per Knopf;
// changed weckt nach jedem Durchgang die offenen Seiten. In run steht für
// das Webinterface, was gerade läuft.
func maintenanceLoop(ctx context.Context, data string, st *store.Store, log *slog.Logger, webURL string, wake <-chan struct{}, changed func(), run *backuprepo.Tracker) {
	// Nicht gleich beim Start: erst die Ports, dann die Wartung.
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	var cleaned time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		syncOwnMarkers(ctx, data, st, log)
		if err := backuprun.TrackActive(ctx, st, time.Now()); err != nil && ctx.Err() == nil {
			log.Warn("Datensicherung: aktive PCs eintragen", "err", err)
		}
		// Vor der .wfbak, denn die nimmt alle abgelegten Versionen mit.
		cleaned = dailyReleaseCleanup(ctx, data, st, log, cleaned, time.Now(), time.Local)
		runMaintenance(ctx, data, st, log, time.Now(), time.Local, run)
		if ctx.Err() == nil {
			if backuprepo.DisksSupported {
				runDiskCheck(ctx, data, log, time.Now(), time.Local, backuprepo.CheckDisks)
			}
			recordHistory(ctx, data, st, log, time.Local)
		}
		changed()
		if ctx.Err() == nil {
			runNotify(ctx, data, st, log, webURL, time.Now(), notify.Send)
		}
		t.Reset(maintenanceTick)
	}
}

// dailyReleaseCleanup löscht alte Agent-Versionen einmal je Termin der
// Wartung und einmal nach dem Start, falls der Server nachts aus ist. last
// ist der zuletzt erledigte Termin; bei einem Fehler, etwa während einer
// Installation, bleibt er stehen, und der nächste Blick versucht es erneut.
func dailyReleaseCleanup(ctx context.Context, data string, st *store.Store, log *slog.Logger, last, now time.Time, loc *time.Location) time.Time {
	sched, err := backuprepo.LoadSchedule(data)
	if err != nil {
		return last // meldet runMaintenance
	}
	slot := sched.Slot(now, loc)
	if slot.Equal(last) {
		return last
	}
	rep, err := cleanupReleases(ctx, data, st, serviceActor, now, false)
	if !rep.Empty() {
		log.Info("Alte Agent-Versionen gelöscht", "ergebnis", rep.Summary())
	}
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("Alte Agent-Versionen löschen, später erneut", "err", err)
		}
		return last
	}
	return slot
}

// runMaintenance führt die fälligen Aufgaben aus und schreibt ihren Stand.
func runMaintenance(ctx context.Context, data string, st *store.Store, log *slog.Logger, now time.Time, loc *time.Location, run *backuprepo.Tracker) {
	sched, err := backuprepo.LoadSchedule(data)
	if err != nil {
		log.Warn("Wartung: Zeitplan", "err", err)
		return
	}
	state, err := backuprepo.LoadState(data)
	if err != nil {
		log.Warn("Wartung: Stand", "err", err)
	}
	slot := sched.Slot(now, loc)
	// Per Knopf angefordert (B4): sofort, auch wenn nicht fällig.
	reqs, err := backuprepo.Requests(data)
	if err != nil {
		log.Warn("Wartung: Anforderungen", "err", err)
	}
	due := func(task string) bool {
		_, asked := reqs[task]
		return asked || backuprepo.Due(state[task], backuprepo.Every[task], slot, now)
	}
	// began ist der Beginn der laufenden Aufgabe, für die Dauer im Log. now
	// taugt dafür nicht: Es gilt für den ganzen Durchgang.
	began := time.Now()
	done := func(task, detail string, err error) {
		took := duration(began)
		if q, ok := reqs[task]; ok {
			if cerr := backuprepo.ClearRequest(data, task, q.At); cerr != nil {
				log.Warn("Wartung: Anforderung entfernen", "err", cerr)
			}
		}
		ts := state[task]
		ts.Record(now, detail, err)
		state[task] = ts
		if err != nil {
			log.Warn("Wartung: "+task, "err", err, "dauer", took)
		} else {
			log.Info("Wartung: "+task, "ergebnis", detail, "dauer", took)
		}
		if err := backuprepo.SaveState(data, state); err != nil {
			log.Warn("Wartung: Stand speichern", "err", err)
		}
	}
	// asked nennt im Audit-Log, wer die Aufgabe per Knopf angefordert hat.
	asked := func(task string) string {
		if q, ok := reqs[task]; ok {
			return " (angefordert von " + q.By + ")"
		}
		return ""
	}
	record := func(action, target, detail string) {
		if err := st.Record(ctx, serviceActor, action, target, detail, now); err != nil && ctx.Err() == nil {
			log.Warn("Wartung: Audit-Log", "err", err)
		}
	}

	// Zuerst die .wfbak: Sie ist klein und am wichtigsten.
	if sched.WfbakDir != "" && due(backuprepo.TaskWfbak) {
		name, detail, err := dailyWfbak(ctx, data, st, sched, now)
		if err != nil {
			// Eigene Aktion: server.backup zählt in der Übersicht als
			// letzte Sicherung (I8).
			record("server.backup-failed", sched.WfbakDir, "tägliche Sicherung fehlgeschlagen: "+err.Error())
		} else {
			record("server.backup", name, detail)
		}
		done(backuprepo.TaskWfbak, detail, err)
	}

	tasks := []string{backuprepo.TaskCleanup, backuprepo.TaskSample, backuprepo.TaskStructure}
	var todo []string
	for _, task := range tasks {
		if due(task) {
			todo = append(todo, task)
		}
	}
	if len(todo) == 0 || ctx.Err() != nil {
		return
	}
	c, err := backuprepo.LoadConfig(data)
	if errors.Is(err, backuprepo.ErrNotConfigured) {
		return
	}
	if err == nil && !c.Confirmed {
		err = backuprepo.ErrUnconfirmed
	}
	if err != nil {
		for _, task := range todo {
			done(task, "", err)
		}
		return
	}
	unlock, err := backuprepo.Lock(data)
	if errors.Is(err, backuprepo.ErrBusy) {
		// Ein Befehl auf der Kommandozeile ist dran; in 5 Minuten erneut.
		log.Info("Wartung: Repository belegt, später erneut")
		return
	}
	if err != nil {
		for _, task := range todo {
			done(task, "", err)
		}
		return
	}
	defer unlock()
	locked := time.Now()
	began = locked
	run.Begin(backuprepo.StepOpen, locked)
	defer run.End()
	s, _, rebuilt, err := backuprepo.Open(ctx, data)
	if err != nil {
		for _, task := range todo {
			done(task, "", err)
		}
		return
	}
	defer s.Index.Close()
	opened := duration(locked)
	if rebuilt != nil && rebuilt.Packs > 0 {
		log.Info("Wartung: Index neu aufgebaut", "packs", rebuilt.Packs, "stände", rebuilt.Snapshots, "beschädigte_packs", rebuilt.DamagedPacks, "beschädigte_stände", rebuilt.DamagedSnapshots)
	}
	for _, task := range todo {
		if ctx.Err() != nil {
			return
		}
		began = time.Now()
		run.Begin(task, began)
		switch task {
		case backuprepo.TaskCleanup:
			rule, err := backuprun.RetentionRules(ctx, st)
			if err != nil {
				done(task, "", err)
				continue
			}
			rep, err := backuprepo.Cleanup(ctx, s, rule, now, loc)
			detail := rep.Summary()
			if err != nil {
				detail = "abgebrochen: " + err.Error() + "; " + detail
			}
			record("backup-repo.cleanup", c.Path, detail+asked(task))
			done(task, detail, err)
		case backuprepo.TaskSample, backuprepo.TaskStructure:
			kind, name := backuprepo.CheckSample, "Stichprobe"
			if task == backuprepo.TaskStructure {
				kind, name = backuprepo.CheckStructure, "Struktur"
			}
			rep, err := backuprepo.Check(ctx, s, kind, 0, now)
			detail := name + ": " + backuprepo.CheckSummary(rep)
			if err != nil {
				detail = name + " abgebrochen: " + err.Error()
			} else if !rep.OK() {
				log.Warn("Datensicherung: Die Prüfung hat Schäden gefunden", "befund", detail)
			}
			record("backup-repo.check", c.Path, detail+asked(task))
			done(task, detail, err)
		}
	}
	health := time.Now()
	run.Begin(backuprepo.StepHealth, health)
	if err := backuprepo.UpdateHealth(ctx, data, s, now); err != nil && ctx.Err() == nil {
		log.Warn("Wartung: Befunde speichern", "err", err)
	}
	// Solange war das Repository für Sicherungen gesperrt.
	log.Info("Wartung: beendet", "dauer", duration(locked), "davon_öffnen", opened, "davon_kennzahlen", duration(health))
}

// runDiskCheck prüft einmal je Termin den Zustand der Festplatten (E49),
// nach der übrigen Wartung, wenn die Platten ohnehin laufen. Das
// Repository braucht sie nicht, darum läuft sie auch ohne und ohne Sperre.
func runDiskCheck(ctx context.Context, data string, log *slog.Logger, now time.Time, loc *time.Location, check func(context.Context, string, time.Time) (string, error)) {
	sched, err := backuprepo.LoadSchedule(data)
	if err != nil {
		return // meldet runMaintenance
	}
	state, err := backuprepo.LoadState(data)
	if err != nil {
		log.Warn("Wartung: Stand", "err", err)
	}
	reqs, err := backuprepo.Requests(data)
	if err != nil {
		log.Warn("Wartung: Anforderungen", "err", err)
	}
	const task = backuprepo.TaskDisks
	q, asked := reqs[task]
	if !asked && !backuprepo.Due(state[task], backuprepo.Every[task], sched.Slot(now, loc), now) {
		return
	}
	began := time.Now()
	detail, err := check(ctx, data, now)
	if err != nil && ctx.Err() != nil {
		return // der Dienst endet
	}
	if asked {
		if cerr := backuprepo.ClearRequest(data, task, q.At); cerr != nil {
			log.Warn("Wartung: Anforderung entfernen", "err", cerr)
		}
	}
	ts := state[task]
	ts.Record(now, detail, err)
	state[task] = ts
	if err != nil {
		log.Warn("Wartung: "+task, "err", err, "dauer", duration(began))
	} else {
		log.Info("Wartung: "+task, "ergebnis", detail, "dauer", duration(began))
	}
	if err := backuprepo.SaveState(data, state); err != nil {
		log.Warn("Wartung: Stand speichern", "err", err)
	}
}

// duration ist die Zeit seit began, gerundet fürs Log.
func duration(began time.Time) time.Duration {
	return time.Since(began).Round(10 * time.Millisecond)
}

// recordHistory hält den Stand aus backup/health.json als Messpunkt des
// Tages fest, für den Zeitverlauf der Seite Speicher und die Hochrechnung
// nach dem Pilot (B4). Der Stand ändert sich nach Aufräumen, Prüfung und
// Rückgängig, auch auf der Kommandozeile, mit B2 nach jedem Lauf; ein
// späterer Stand desselben Tages ersetzt den früheren. Das Laufwerk fragt
// sie nur, wenn sich der Stand geändert hat.
func recordHistory(ctx context.Context, data string, st *store.Store, log *slog.Logger, loc *time.Location) {
	h, err := backuprepo.LoadHealth(data)
	if err != nil {
		log.Warn("Zeitverlauf", "err", err)
		return
	}
	if h.At.IsZero() {
		return
	}
	day := h.At.In(loc).Format(time.DateOnly)
	at, err := st.StoragePointAt(ctx, day)
	if err != nil {
		log.Warn("Zeitverlauf", "err", err)
		return
	}
	if at.UnixMilli() == h.At.UnixMilli() {
		return
	}
	p := store.StoragePoint{Day: day, At: h.At, Snapshots: h.Stats.Snapshots, Logical: h.Stats.Logical,
		Unique: h.Stats.Unique, Stored: h.Stats.Stored, Packs: h.Packs}
	if c, err := backuprepo.LoadConfig(data); err == nil {
		if free, total, err := backuprepo.DiskSpace(c.Path); err == nil && total > 0 {
			p.Used, p.Total = int64(total-free), int64(total)
		}
	}
	for _, c := range h.Stats.PCs {
		p.PCs = append(p.PCs, store.StoragePointPC{PC: c.PC.String(), Snapshots: c.Snapshots, Logical: c.Logical, Own: c.Own, Shared: c.Shared})
	}
	if err := st.SaveStoragePoint(ctx, p); err != nil && ctx.Err() == nil {
		log.Warn("Zeitverlauf speichern", "err", err)
	}
}

// sendFunc ist notify.Send, im Test ersetzbar.
type sendFunc func(ctx context.Context, c notify.Config, pass []byte, m notify.Mail, now time.Time) error

// runNotify schickt die Mails über neue und behobene Probleme.
func runNotify(ctx context.Context, data string, st *store.Store, log *slog.Logger, webURL string, now time.Time, send sendFunc) {
	c, err := notify.LoadConfig(data)
	if errors.Is(err, notify.ErrNotConfigured) {
		return
	}
	if err != nil {
		log.Warn("Mail: Einrichtung", "err", err)
		return
	}
	pass, err := notify.LoadPass(data, c)
	if err != nil {
		log.Warn("Mail", "err", err)
		return
	}
	link := c.Link
	if link == "" {
		link = webURL
	}
	problems := backuprepo.Problems(data, now, func(id string) string {
		if a, err := st.GetAgent(ctx, id); err == nil && a.Hostname != "" {
			return a.Hostname
		}
		return "PC " + id
	})
	if ov, err := backuprun.OverdueProblems(ctx, st, now); err != nil {
		log.Warn("Mail: überfällige Sicherungen", "err", err)
	} else {
		problems = append(problems, ov...)
	}
	if hp, err := backuprun.HaltedProblems(ctx, st); err != nil {
		log.Warn("Mail: angehaltene Sicherungen", "err", err)
	} else {
		problems = append(problems, hp...)
	}
	problems = append(problems, updateProblems(data, Version, now)...)
	sent, err := notify.Run(ctx, data, problems, link, now, func(m notify.Mail) error {
		return send(ctx, c, pass, m, now)
	})
	to := strings.Join(c.To, ", ")
	for _, m := range sent {
		if rerr := st.Record(ctx, serviceActor, "notify.mail", to, m.Subject, now); rerr != nil && ctx.Err() == nil {
			log.Warn("Mail: Audit-Log", "err", rerr)
		}
	}
	if err != nil {
		log.Warn("Mail nicht gesendet, nächster Versuch in einer Stunde", "err", err)
	}
}

// dailyWfbak schreibt die tägliche .wfbak ins Ziel aus dem Zeitplan und
// löscht die ältesten über die Aufbewahrung hinaus.
func dailyWfbak(ctx context.Context, data string, st *store.Store, sched backuprepo.Schedule, now time.Time) (name, detail string, err error) {
	if err := backuprepo.CheckWfbakTarget(data, sched.WfbakDir); err != nil {
		return "", "", err
	}
	pf := filepath.Join(data, passFile)
	if !fileExists(pf) {
		return "", "", errors.New("keine Passphrase: winfleet-server backup-passphrase setzen")
	}
	pass, err := backupPassphrase(data, pf, false)
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(sched.WfbakDir, 0o700); err != nil {
		return "", "", err
	}
	// Die .wfbak ist mit der Passphrase verschlüsselt; ließ sich das Ziel
	// nicht schützen, etwa auf einer Freigabe, wird trotzdem gesichert.
	protectErr := datadir.Protect(sched.WfbakDir)
	if err := backuprepo.EnsureMarker(sched.WfbakDir, backuprepo.MarkerWfbak); err != nil {
		return "", "", err
	}
	name = backuprepo.WfbakName(now)
	m, size, err := writeWfbak(ctx, data, st, filepath.Join(sched.WfbakDir, name), pass)
	if err != nil {
		return name, "", err
	}
	removed, err := backuprepo.PruneWfbak(sched.WfbakDir, sched.Keep)
	detail = fmt.Sprintf("%d Dateien, %d Byte", len(m.Files), size)
	if len(removed) > 0 {
		detail += fmt.Sprintf("; %d ältere gelöscht (%s)", len(removed), strings.Join(removed, ", "))
	}
	if protectErr != nil {
		detail += "; Ziel nicht geschützt: " + protectErr.Error()
	}
	if err != nil {
		return name, detail, fmt.Errorf("ältere .wfbak löschen: %w", err)
	}
	return name, detail, nil
}
