package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Laufende Sicherungen (E35): Übersicht, PC-Liste und PC-Detail. Die Zahlen
// liegen nur im Speicher des Dienstes.

// backupProgress ist eine laufende Sicherung, fertig für die Vorlage.
type backupProgress struct {
	backuprun.ActiveRun
	Host       string
	What       string // „erste Sicherung“, „Jetzt sichern“ oder „Fenster“
	Headline   string // etwa „57 % · 120 von 210 GB“
	HasPercent bool
	Pct        int
	Details    []string
	// CanCancel: Der Agent kennt backup.cancel (E38). Cancelling: Der
	// Abbruch ist unterwegs.
	CanCancel, Cancelling bool
}

// activeBackups liefert die laufenden Sicherungen, mit agent nur dessen.
func (s *Server) activeBackups(ctx context.Context, agents []store.Agent, agent string) []backupProgress {
	if s.BackupActive == nil {
		return nil
	}
	byID := map[string]store.Agent{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	var out []backupProgress
	for _, a := range s.BackupActive() {
		if agent != "" && a.AgentID != agent {
			continue
		}
		pc := byID[a.AgentID]
		if pc.Hostname == "" {
			pc.Hostname = "PC " + a.AgentID[:min(8, len(a.AgentID))]
		}
		out = append(out, describeBackup(a, pc, s.Now()))
	}
	if len(out) == 0 {
		return nil
	}
	cancelled, err := s.Store.CancelledBackups(ctx, s.Now())
	if err != nil {
		s.Log.Warn("Abgebrochene Sicherungen nicht lesbar", "err", err)
	}
	for i := range out {
		out[i].Cancelling = cancelled[out[i].ID]
	}
	return out
}

func describeBackup(a backuprun.ActiveRun, pc store.Agent, now time.Time) backupProgress {
	b := backupProgress{ActiveRun: a, Host: pc.Hostname, What: "Fenster"}
	b.CanCancel = pc.Status == store.StatusActive && knows(pc, protocol.MinAgentBackupCancel)
	tooOld := olderVersion(version(pc.AgentVersion), version(protocol.MinAgentBackupProgress))
	if a.Trigger == protocol.BackupTriggerNow {
		b.What = "Jetzt sichern"
	}
	if a.First {
		b.What = "erste Sicherung"
	}
	add := func(f string, v ...any) { b.Details = append(b.Details, fmt.Sprintf(f, v...)) }
	b.Pct, b.HasPercent = a.Percent()
	about := ""
	if a.Estimated {
		about = "etwa "
	}
	switch {
	case !a.Reported && !tooOld && a.Uploaded == 0:
		b.Headline = "bereitet vor" // Snapshot, die erste Meldung kommt noch
	case !a.Reported:
		b.Headline = size(a.Uploaded) + " hochgeladen"
	case a.Phase == protocol.BackupPhaseCount:
		b.Headline = "zählt Dateien"
		add("bisher %d Dateien, %s", a.Total.Files, size(a.Total.Bytes))
	case a.Phase == protocol.BackupPhaseCommit:
		b.Headline = "schließt den Stand ab"
	case b.HasPercent:
		b.Headline = fmt.Sprintf("%s%d %% · %s von %s%s geprüft", about, b.Pct, size(a.Done.Bytes), about, size(a.Goal))
	default:
		b.Headline = size(a.Done.Bytes) + " geprüft"
	}
	if a.Volume != "" && a.Phase != protocol.BackupPhaseCommit {
		add("Laufwerk %s", a.Volume)
	}
	// Auch die Dateien: Bei vielen kleinen stehen die Prozent fast still.
	if a.Phase == protocol.BackupPhaseFiles {
		if a.Total.Files > 0 {
			add("%d von %d Dateien", a.Done.Files, a.Total.Files)
		} else {
			add("%d Dateien", a.Done.Files)
		}
	}
	if a.ReadRate > 0 {
		add("liest %s", speed(a.ReadRate))
	}
	if a.UploadRate > 0 {
		add("lädt %s hoch", speed(a.UploadRate))
	}
	if a.Reported && a.Phase != protocol.BackupPhaseCount {
		add("%s hochgeladen", size(a.Uploaded))
	}
	if a.DefenderExclusion {
		add("bis zum Ende des Laufs von Defender ausgenommen")
	}
	if a.First && a.Before > 0 {
		add("bisher insgesamt %s hochgeladen", size(a.Before+a.Uploaded))
	}
	if d := now.Sub(a.StartedAt); d >= time.Minute {
		add("seit %s", durationText(int(d.Minutes())))
	}
	if a.Remaining > 0 {
		add("noch etwa %s", durationText(max(1, int(a.Remaining.Round(time.Minute).Minutes()))))
	}
	if !a.Reported && tooOld {
		add("Prozent und Restzeit erst ab Agent %s", protocol.MinAgentBackupProgress)
	}
	return b
}

// knows meldet, ob der Agent des PCs mindestens die Version min hat.
func knows(pc store.Agent, min string) bool {
	v := version(pc.AgentVersion)
	return v != nil && !olderVersion(v, version(min))
}

// backupCancelLifetime: Ein Abbruch, den der PC nicht bald abholt, ist
// gegenstandslos; der Lauf endet dann ohnehin ohne Verbindung.
const backupCancelLifetime = time.Hour

// runningBackup liefert den laufenden Lauf aus der Adresse, samt PC.
func (s *Server) runningBackup(w http.ResponseWriter, r *http.Request) (store.Agent, backupProgress, bool) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || (err == nil && a.Status != store.StatusActive) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht oder er ist gesperrt.")
		return a, backupProgress{}, false
	} else if err != nil {
		s.fail(w, r, err)
		return a, backupProgress{}, false
	}
	for _, b := range s.activeBackups(r.Context(), []store.Agent{a}, a.ID) {
		if b.ID != r.PathValue("run") {
			continue
		}
		if !b.CanCancel {
			s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Abbrechen geht erst ab Agent %s; auf diesem PC läuft %s.", protocol.MinAgentBackupCancel, a.AgentVersion))
			return a, b, false
		}
		return a, b, true
	}
	s.renderError(w, r, http.StatusConflict, "Diese Sicherung läuft nicht mehr.")
	return a, backupProgress{}, false
}

// getBackupCancel fragt nach, bevor ein Lauf abgebrochen wird (E38). Ohne
// Passwort: Der Abbruch löscht nichts.
func (s *Server) getBackupCancel(w http.ResponseWriter, r *http.Request) {
	a, b, ok := s.runningBackup(w, r)
	if !ok {
		return
	}
	text := "Der PC hält den Lauf sofort an, auch wenn dort gerade etwas anderes läuft; spätestens nach 2 Minuten ist er beendet. " +
		"Aus diesem Lauf entsteht kein Stand. Was schon hochgeladen ist, bleibt und wird beim nächsten Mal nicht noch einmal übertragen. " +
		"Von selbst sichert der PC erst wieder im nächsten Sicherungsfenster; früher geht es mit „Jetzt sichern“."
	if b.What == "erste Sicherung" {
		text += " Dieser PC hat noch keinen Stand, aus dem sich etwas zurückholen ließe."
	}
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "Sicherung abbrechen", Nav: "pcs", Data: confirmData{
		Heading: "Sicherung abbrechen?",
		Text:    text,
		Targets: []string{fmt.Sprintf("%s (%s, %s)", a.Hostname, b.What, b.Headline)},
		Action:  "/pcs/" + a.ID + "/sicherung/lauf/" + b.ID + "/abbrechen", Button: "Sicherung abbrechen", Cancel: "/pcs/" + a.ID + "#sicherung", Back: "Weiter sichern", Danger: true,
	}})
}

func (s *Server) postBackupCancel(w http.ResponseWriter, r *http.Request) {
	a, b, ok := s.runningBackup(w, r)
	if !ok {
		return
	}
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	if !b.Cancelling {
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), a.ID, protocol.CmdBackupCancel, protocol.BackupCancelParams{Run: b.ID}, backupCancelLifetime); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/pcs/"+a.ID+"?ok=sicherung-abbrechen#sicherung", http.StatusSeeOther)
}

// speed schreibt Byte je Sekunde, etwa „48,0 MB/s“.
func speed(n int64) string { return size(n) + "/s" }

// meanSpeed ist das Mittel über eine Dauer, „–“ ohne Aussage.
func meanSpeed(bytes, seconds int64) string {
	if bytes <= 0 || seconds <= 0 {
		return "–"
	}
	return speed(bytes / seconds)
}
