package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Live-Ansicht eines PCs: Zustand, der jüngste Auftrag und seine Schritte.
// Der Server rendert sie beim Laden der Seite und schickt sie danach als
// JSON über Server-Sent Events; static/live.js setzt die Texte ein.

type liveView struct {
	State  string    `json:"state"`
	Tone   string    `json:"tone"`
	Job    *liveJob  `json:"job,omitempty"`
	Bars   []liveBar `json:"bars"`
	Steps  []liveRow `json:"steps"`
	Active bool      `json:"active"`
}

// liveBar ist der Fortschritt eines Teils in Paketen, etwa „3 von 7 fertig“.
// Er entsteht nur aus Meldungen mit Gesamtzahl (ab Agent 0.9.2).
type liveBar struct {
	Title string   `json:"title"`
	Text  string   `json:"text"`
	Segs  []barSeg `json:"segs"`
}

type liveJob struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	StatusText string `json:"status_text"`
	Tone       string `json:"tone"`
	Error      string `json:"error,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Issued     string `json:"issued"`
	By         string `json:"by"`
}

type liveRow struct {
	Title  string `json:"title"`
	State  string `json:"state"`
	Tone   string `json:"tone"`
	Detail string `json:"detail,omitempty"`
	Time   string `json:"time,omitempty"`
	Until  string `json:"until,omitempty"` // RFC 3339: Ende einer Pause, für den Countdown
}

// Aufträge, die die Live-Ansicht zeigt.
var liveCommands = map[protocol.Name]string{
	protocol.CmdRunNow:           "Lauf",
	protocol.CmdWingetUpgrade:    "Upgrade",
	protocol.CmdInventoryScan:    "Inventar",
	protocol.CmdWingetInstall:    "Installation",
	protocol.CmdWingetUninstall:  "Entfernen",
	protocol.CmdWingetReinstall:  "Uninstall-Install",
	protocol.CmdDefenderUpdate:   "Defender-Update",
	protocol.CmdWUScan:           "Windows-Update-Suche",
	protocol.CmdBackupRestore:    "Zurückschreiben",
	protocol.CmdInventoryMeasure: "Größen messen",
	protocol.CmdSoftwareRemove:   "Programm entfernen",
}

var outcomeText = map[string][2]string{
	protocol.OutcomeUpgraded:       {"aktualisiert", "t-ok"},
	protocol.OutcomeRebootRequired: {"nach Neustart wirksam", "t-warn"},
	protocol.OutcomeUpToDate:       {"inzwischen aktuell", "t-ok"},
	protocol.OutcomeExcluded:       {"ausgenommen", "t-off"},
	protocol.OutcomeFailed:         {"fehlgeschlagen", "t-err"},
	protocol.OutcomeTimeout:        {"Zeitlimit", "t-err"},
	protocol.OutcomeUnclear:        {"unklar", "t-warn"},
	protocol.OutcomeNotInstalled:   {"nicht installiert", "t-off"},
	protocol.OutcomeNotWinget:      {"nicht aus winget", "t-off"},
	protocol.OutcomeAmbiguous:      {"mehrdeutig", "t-warn"},
	protocol.OutcomeMissingAfter:   {"danach nicht mehr installiert", "t-crit"},
	protocol.OutcomeNotUpdatable:   {"nicht aktualisierbar", "t-off"},
	protocol.OutcomeInstalled:      {"installiert", "t-ok"},
	protocol.OutcomeSkipped:        {"übersprungen", "t-off"},
	// M7
	protocol.OutcomeAlreadyInstalled:    {"schon installiert", "t-ok"},
	protocol.OutcomeUninstalled:         {"entfernt", "t-ok"},
	protocol.OutcomeReinstalled:         {"neu installiert", "t-ok"},
	protocol.OutcomeRestored:            {"alte Version wiederhergestellt", "t-err"},
	protocol.OutcomeMissingAfterFailure: {"fehlt nach Uninstall-Install", "t-crit"},
}

func outcome(o string) (string, string) {
	if t, ok := outcomeText[o]; ok {
		return t[0], t[1]
	}
	return o, "t-off"
}

var partTitle = map[string]string{"winget": "Programme (winget)", "wu": "Windows Update", "reboot": "Neustart-Entscheidung"}

func clock(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("15:04:05")
}

func versions(from, to string) string {
	switch {
	case from == "" && to == "":
		return ""
	case from == to || to == "":
		return from
	}
	return from + " → " + to
}

// stepsFromProgress baut die Schritte aus den Fortschrittsmeldungen. Jedes
// Paket und jeder Teil ist eine Zeile, in der Reihenfolge des ersten
// Auftretens.
func stepsFromProgress(events []protocol.Progress) []liveRow {
	var rows []liveRow
	index := map[string]int{}
	row := func(key, title string) *liveRow {
		i, ok := index[key]
		if !ok {
			rows = append(rows, liveRow{Title: title})
			i = len(rows) - 1
			index[key] = i
		}
		return &rows[i]
	}
	for _, e := range events {
		switch e.Kind {
		case protocol.ProgressPartStart:
			r := row("part:"+e.Part, partTitle[e.Part])
			r.State, r.Tone, r.Time = "läuft", "t-run", clock(e.At)
		case protocol.ProgressPartDone:
			r := row("part:"+e.Part, partTitle[e.Part])
			r.State, r.Tone, r.Detail, r.Time = "erledigt", "t-ok", e.Detail, clock(e.At)
			if e.Outcome == protocol.PartFailed {
				r.State, r.Tone = "nicht erledigt", "t-err"
				if e.Error != "" {
					r.Detail = e.Error + ": " + e.Detail
				}
			}
		case protocol.ProgressInventory:
			title := "Inventar vorher"
			if strings.HasPrefix(e.Detail, "Windows Update") {
				title = "Windows Update: Suche"
			}
			r := row("inventory:"+title, title)
			r.State, r.Tone, r.Detail, r.Time = "erledigt", "t-ok", e.Detail, clock(e.At)
		case protocol.ProgressPkgQueued:
			// Steht an (ab Agent 0.9.4): Zeile anlegen, solange nichts
			// Neueres zum Paket kam.
			r := row(pkgKey(e), nameOr(e.Name, e.Package))
			if r.State == "" {
				r.State, r.Tone, r.Detail = "offen", "t-off", versions(e.From, e.To)
			}
		case protocol.ProgressPkgStart:
			r := row(pkgKey(e), nameOr(e.Name, e.Package))
			r.State, r.Tone, r.Time = "läuft", "t-run", clock(e.At)
			r.Detail = versions(e.From, e.To)
			if e.MaxAttempts > 1 {
				r.Detail += fmt.Sprintf(", Versuch 1 von %d", e.MaxAttempts)
			}
		case protocol.ProgressPkgRetry:
			r := row(pkgKey(e), nameOr(e.Name, e.Package))
			r.State, r.Tone, r.Time = fmt.Sprintf("Versuch %d von %d", e.Attempt+1, e.MaxAttempts), "t-run", clock(e.At)
			r.Detail = fmt.Sprintf("letzter Versuch: %s, Pause %s", e.Error, (time.Duration(e.WaitSeconds) * time.Second).String())
			r.Until = e.At.Add(time.Duration(e.WaitSeconds) * time.Second).UTC().Format(time.RFC3339)
		case protocol.ProgressPkgStep:
			r := row(pkgKey(e), nameOr(e.Name, e.Package))
			r.State, r.Tone, r.Time, r.Until = "läuft", "t-run", clock(e.At), ""
			r.Detail = e.Detail
		case protocol.ProgressPkgDone:
			r := row(pkgKey(e), nameOr(e.Name, e.Package))
			r.State, r.Tone = outcome(e.Outcome)
			r.Time, r.Until = clock(e.At), ""
			r.Detail = versions(e.From, e.To)
			if e.Attempt > 0 {
				r.Detail += fmt.Sprintf(", %d %s", e.Attempt, map[bool]string{true: "Versuch", false: "Versuche"}[e.Attempt == 1])
			}
			if e.Error != "" {
				r.Detail += ", " + e.Error
			}
		}
	}
	return rows
}

// barsFromProgress zählt je Teil die fertigen, fehlgeschlagenen und
// laufenden Pakete. Meldungen ohne Gesamtzahl (ältere Agents, einzelne
// Pakete) ergeben keinen Balken.
func barsFromProgress(events []protocol.Progress) []liveBar {
	type count struct {
		part         string
		total        int
		started      map[int]bool
		done, failed map[int]bool
		last         int // Nummer des zuletzt begonnenen Pakets
	}
	var order []*count
	byPart := map[string]*count{}
	part := ""
	for _, e := range events {
		if e.Kind == protocol.ProgressPartStart {
			part = e.Part
			continue
		}
		if (e.Kind != protocol.ProgressPkgStart && e.Kind != protocol.ProgressPkgDone) || e.Total <= 0 || e.Index <= 0 {
			continue
		}
		c := byPart[part]
		if c == nil {
			c = &count{part: part, started: map[int]bool{}, done: map[int]bool{}, failed: map[int]bool{}}
			byPart[part] = c
			order = append(order, c)
		}
		c.total = max(c.total, e.Total)
		if e.Kind == protocol.ProgressPkgStart {
			c.started[e.Index], c.last = true, e.Index
			continue
		}
		c.done[e.Index] = true
		if _, tone := outcome(e.Outcome); tone == "t-err" || tone == "t-crit" {
			c.failed[e.Index] = true
		}
	}
	var bars []liveBar
	for _, c := range order {
		running := 0
		for i := range c.started {
			if !c.done[i] {
				running++
			}
		}
		done, failed := len(c.done), len(c.failed)
		total := max(c.total, done+running)
		title := partTitle[c.part]
		if title == "" {
			title = "Pakete"
		}
		text := fmt.Sprintf("%d von %d fertig", done, total)
		if failed > 0 {
			text += fmt.Sprintf(", %d fehlgeschlagen", failed)
		}
		switch {
		case running == 1 && !c.done[c.last] && c.started[c.last]:
			text += fmt.Sprintf(" · Paket %d läuft", c.last)
		case running > 1:
			text += fmt.Sprintf(" · %d werden installiert", running)
		}
		bars = append(bars, liveBar{Title: title, Text: text,
			Segs: segments(total, segCount{done - failed, "seg-ok"}, segCount{failed, "seg-err"}, segCount{running, "seg-run"})})
	}
	return bars
}

// pkgKey ordnet Meldungen einer Zeile zu: über die Paket-ID oder KB, bei
// Windows-Updates ohne KB über den Titel.
func pkgKey(e protocol.Progress) string {
	if e.Package != "" {
		return "pkg:" + e.Package
	}
	return "name:" + e.Name
}

func nameOr(name, id string) string {
	if name != "" {
		return name
	}
	return id
}

// stepsFromResult baut die Schritte aus dem gespeicherten Ergebnis, etwa
// nach einem Neustart des Servers.
func stepsFromResult(j store.Job) []liveRow {
	if j.Result == "" {
		return nil
	}
	pkgRows := func(list []protocol.PackageResult) []liveRow {
		var rows []liveRow
		for _, p := range list {
			state, tone := outcome(p.Outcome)
			d := versions(p.FromVersion, p.ToVersion)
			if p.Error != "" {
				d += ", " + p.Error
			}
			rows = append(rows, liveRow{Title: nameOr(p.Name, p.ID), State: state, Tone: tone, Detail: d})
		}
		return rows
	}
	switch j.Command.Name {
	case protocol.CmdRunNow:
		var d protocol.RunData
		if json.Unmarshal([]byte(j.Result), &d) != nil {
			return nil
		}
		var rows []liveRow
		for _, p := range []struct {
			key string
			r   *protocol.PartResult
		}{{"winget", d.Winget}, {"wu", d.WU}, {"reboot", d.Reboot}} {
			if p.r == nil {
				continue
			}
			state, tone := "erledigt", "t-ok"
			detail := p.r.Detail
			if p.r.Status == protocol.PartFailed {
				state, tone = "nicht erledigt", "t-err"
				if p.r.Error != "" {
					detail = p.r.Error + ": " + detail
				}
			}
			rows = append(rows, liveRow{Title: partTitle[p.key], State: state, Tone: tone, Detail: detail})
			rows = append(rows, pkgRows(p.r.Packages)...)
		}
		return rows
	case protocol.CmdWingetUpgrade, protocol.CmdWingetInstall, protocol.CmdWingetUninstall, protocol.CmdWingetReinstall:
		var d protocol.UpgradeData
		if json.Unmarshal([]byte(j.Result), &d) != nil {
			return nil
		}
		return pkgRows([]protocol.PackageResult{d.Package})
	}
	return nil
}

func isActive(status string) bool {
	return status == "pending" || status == "delivered" || status == "accepted"
}

// buildLive stellt die Live-Ansicht eines PCs zusammen.
func (s *Server) buildLive(ctx context.Context, agentID string) (liveView, error) {
	var v liveView
	f, err := s.loadFleet(ctx)
	if err != nil {
		return v, err
	}
	for _, p := range f.PCs {
		if p.ID == agentID {
			v.State, v.Tone = p.State, p.Tone
		}
	}
	jobs, err := s.Store.ListJobs(ctx, agentID, 10)
	if err != nil {
		return v, err
	}
	for _, j := range jobs {
		label, ok := liveCommands[j.Command.Name]
		if !ok {
			continue
		}
		full, err := s.Store.GetJob(ctx, j.Command.ID) // mit Ergebnis
		if err != nil {
			return v, err
		}
		v.Active = isActive(j.Status)
		state := map[string]string{"pending": "wartet auf den PC", "delivered": "zugestellt", "accepted": "läuft"}[j.Status]
		if state == "" {
			state = jobState(j.Status)
		}
		v.Job = &liveJob{ID: j.Command.ID, Label: label, Status: j.Status, StatusText: state,
			Tone: jobTone(j.Status), Error: j.Error, Detail: j.Detail,
			Issued: j.Command.IssuedAt.Local().Format("02.01. 15:04"), By: j.CreatedBy}
		if s.Live != nil {
			events := s.Live.Progress(j.Command.ID)
			v.Steps, v.Bars = stepsFromProgress(events), barsFromProgress(events)
		}
		if len(v.Steps) == 0 {
			v.Steps = stepsFromResult(full)
		}
		break
	}
	if v.Steps == nil {
		v.Steps = []liveRow{}
	}
	if v.Bars == nil {
		v.Bars = []liveBar{}
	}
	return v, nil
}

// getLive schickt die Live-Ansicht als Server-Sent Events, bis der Browser
// die Verbindung schließt, die Sitzung endet oder nach liveMax. Der Browser
// verbindet sich danach von selbst neu.
const (
	liveMax       = 20 * time.Minute
	liveKeepalive = 15 * time.Second
)

func (s *Server) getLive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Store.GetAgent(r.Context(), id); err != nil {
		http.Error(w, "unbekannter PC", http.StatusNotFound)
		return
	}
	sess, _ := sessionFrom(r)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), liveMax)
	defer cancel()
	var wake <-chan struct{}
	if s.Live != nil {
		ch, unsub := s.Live.Subscribe(id)
		defer unsub()
		wake = ch
	}
	send := func() bool {
		v, err := s.buildLive(ctx, id)
		if err != nil {
			s.Log.Warn("Live-Ansicht", "agent", id, "err", err)
			return false
		}
		b, _ := json.Marshal(v)
		rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(w, "retry: 5000\ndata: %s\n\n", b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send() {
		return
	}
	tick := time.NewTicker(liveKeepalive)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			// Mehrere Meldungen kurz hintereinander zusammenfassen.
			select {
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			if !send() {
				return
			}
		case <-tick.C:
			// Sitzung weiter gültig? Sonst endet der Strom.
			if _, err := s.Store.PeekSession(ctx, sess.token, s.Now()); err != nil {
				return
			}
			rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}

// getLiveAll meldet Übersichtsseiten, dass sich etwas geändert haben kann:
// bei jeder Meldung eines PCs und jedem neuen Auftrag, gebündelt auf
// höchstens eine Meldung je liveAllDebounce, und sonst alle liveAllTick, weil
// Zustände wie „offline“ auch ohne Meldung kippen. Der Strom enthält außer
// der Version des Servers keine Daten; static/refresh.js lädt daraufhin die markierten Abschnitte neu.
var (
	liveAllDebounce = 2 * time.Second
	liveAllTick     = time.Minute
)

func (s *Server) getLiveAll(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), liveMax)
	defer cancel()
	var wake <-chan struct{}
	if s.Live != nil {
		ch, unsub := s.Live.SubscribeAll()
		defer unsub()
		wake = ch
	}
	write := func(msg string) bool {
		rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprint(w, msg); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	// Die Version zuerst: Nach einem Server-Update lädt sich eine offene Seite
	// damit ganz neu (refresh.js).
	if !write("retry: 5000\n: verbunden\n\nevent: version\ndata: " + s.Version + "\n\n") {
		return
	}
	keep := time.NewTicker(liveKeepalive)
	defer keep.Stop()
	tick := time.NewTicker(liveAllTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			select {
			case <-time.After(liveAllDebounce):
			case <-ctx.Done():
				return
			}
			if !write("data: change\n\n") {
				return
			}
		case <-tick.C:
			if !write("data: tick\n\n") {
				return
			}
		case <-keep.C:
			if _, err := s.Store.PeekSession(ctx, sess.token, s.Now()); err != nil {
				return
			}
			if !write(": keepalive\n\n") {
				return
			}
		}
	}
}
