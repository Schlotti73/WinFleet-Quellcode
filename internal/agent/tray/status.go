// Package tray ist das Symbol im Infobereich (E41): der Status, den der
// Dienst dafür zusammenstellt, der Start des Symbols in den Sitzungen der
// angemeldeten Nutzer und das Symbol selbst.
//
// Der Dienst gibt nur fertigen Text heraus und nimmt vom Symbol nichts an:
// Der Weg ist eine Pipe, in die nur er schreibt. Die Alltagssicht nennt nie
// Pfade; was technische Einzelheiten sind, steht nur in Details und Log und
// geht nur mit protocol.TrayDetails heraus.
package tray

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Zustände des Symbols, vom wichtigsten zum unwichtigsten.
const (
	StateWorking = "working" // arbeitet
	StateReboot  = "reboot"  // Neustart nötig
	StateOffline = "offline" // keine Verbindung
	StateReady   = "ready"   // bereit
)

// Row ist eine Zeile im Fenster.
type Row struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}

// Status ist alles, was das Symbol erfährt.
type Status struct {
	State string `json:"state"`
	// Title ist die Überschrift im Fenster, Short die Kurzzeile beim Zeigen
	// mit der Maus.
	Title string `json:"title"`
	Short string `json:"short"`
	Rows  []Row  `json:"rows"`
	// Nur mit protocol.TrayDetails:
	Details []Row    `json:"details,omitempty"`
	Log     []string `json:"log,omitempty"`
}

// maxShort: Windows zeigt höchstens 127 Zeichen.
const maxShort = 120

// Task ist der laufende Auftrag.
type Task struct {
	Name    protocol.Name
	Target  string // Programm, leer wenn unbekannt
	Part    string // laufender Teil von run.now
	Package string // Programm oder Update in Arbeit
	Index   int
	Total   int
}

// LastRun ist der letzte Lauf (run.now), gespeichert in state\tray.json.
type LastRun struct {
	ID       string    `json:"id"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// Backup ist der Stand der Sicherung.
type Backup struct {
	Enabled  bool
	Running  bool
	Stopping bool // im Webinterface abgebrochen, hält gleich an
	Progress protocol.BackupProgress
	// Goal sind die erwarteten Bytes, 0 wenn unbekannt; Remaining ist 0 ohne
	// Aussage.
	Goal      int64
	Remaining time.Duration
	// LastDone ist die letzte fertige Sicherung. Last und LastStatus sind der
	// letzte Versuch.
	LastDone   time.Time
	Last       time.Time
	LastStatus string
	Next       time.Time
}

// Snapshot ist die Lage des Agents zu einem Zeitpunkt.
type Snapshot struct {
	Now     time.Time
	Loc     *time.Location
	Version string

	Task     *Task
	Checking bool // tägliche Prüfungen im Leerlauf
	Updating bool // Agent-Update

	Backup        Backup
	LastRun       *LastRun
	NextWindow    time.Time
	RebootPending bool
	Connected     bool
	LastContact   time.Time

	// Technische Einzelheiten.
	Details  bool
	Programs []string // offene Programm-Updates
	Windows  []string // offene Windows-Updates
	Defender *protocol.DefenderStatus
	Log      []string
}

// Render macht aus der Lage den Text für das Symbol.
func Render(s Snapshot) Status {
	if s.Loc == nil {
		s.Loc = time.Local
	}
	task := s.taskText()
	backup := s.backupText()
	st := Status{State: StateReady, Title: "WinFleet ist bereit"}
	switch {
	case task != "" || s.Backup.Running:
		st.State, st.Title = StateWorking, "WinFleet arbeitet"
		var short []string
		if task != "" {
			short = append(short, task)
		}
		if s.Backup.Running {
			short = append(short, "Sicherung "+backup)
		}
		st.Short = strings.Join(short, "; ")
	case s.RebootPending:
		st.State, st.Title, st.Short = StateReboot, "Neustart nötig", "Windows wartet auf einen Neustart"
	case !s.Connected:
		st.State, st.Title, st.Short = StateOffline, "Keine Verbindung zum Server", "keine Verbindung zum Server"
	default:
		st.Short = "bereit"
	}
	st.Short = clip("WinFleet: "+st.Short, maxShort)

	row := func(label, text string) { st.Rows = append(st.Rows, Row{label, text}) }
	if task == "" {
		task = "keine"
	}
	row("Laufende Aufgabe", task)
	if s.Backup.Running {
		row("Sicherung", backup)
	}
	row("Letzter Lauf", s.lastRunText())
	if s.Backup.Enabled {
		row("Letzte Sicherung", s.lastBackupText())
	}
	row("Nächstes Wartungsfenster", s.when(s.NextWindow, "keines geplant"))
	if s.Backup.Enabled {
		row("Nächstes Sicherungsfenster", s.when(s.Backup.Next, "keines geplant"))
	}
	if s.RebootPending {
		row("Neustart", "nötig, Windows wartet darauf")
	} else {
		row("Neustart", "nicht nötig")
	}
	switch {
	case s.Connected:
		row("Verbindung zum Server", "in Ordnung")
	case s.LastContact.IsZero():
		row("Verbindung zum Server", "keine seit dem Start")
	default:
		row("Verbindung zum Server", "keine, zuletzt "+s.when(s.LastContact, ""))
	}
	row("Version", s.Version)
	if s.Details {
		st.Details, st.Log = s.details(), s.Log
	}
	return st
}

var taskTexts = map[protocol.Name]string{
	protocol.CmdInventoryScan:    "Liste der Programme wird erneuert",
	protocol.CmdInventoryMeasure: "Größe der Programme wird gemessen",
	protocol.CmdWingetSearch:     "Programme werden gesucht",
	protocol.CmdWUScan:           "Windows-Updates werden gesucht",
	protocol.CmdWUInstall:        "Windows-Updates werden installiert",
	protocol.CmdSystemReboot:     "PC wird neu gestartet",
	protocol.CmdRunNow:           "Updates werden installiert",
	protocol.CmdAgentUpdate:      "WinFleet wird aktualisiert",
	protocol.CmdDefenderUpdate:   "Virenschutz wird aktualisiert",
	protocol.CmdBackupRestore:    "Dateien aus der Sicherung werden zurückgeschrieben",
}

var targetTexts = map[protocol.Name]string{
	protocol.CmdWingetUpgrade:   "wird aktualisiert",
	protocol.CmdWingetInstall:   "wird installiert",
	protocol.CmdWingetUninstall: "wird entfernt",
	protocol.CmdWingetReinstall: "wird neu installiert",
	protocol.CmdSoftwareRemove:  "wird entfernt",
}

func (s Snapshot) taskText() string {
	t := s.Task
	switch {
	case t == nil && s.Updating:
		return taskTexts[protocol.CmdAgentUpdate]
	case t == nil && s.Checking:
		return "Programme und Updates werden geprüft"
	case t == nil:
		return ""
	}
	if verb, ok := targetTexts[t.Name]; ok {
		return safeName(t.Target, "Ein Programm") + " " + verb
	}
	if t.Package != "" {
		text := safeName(t.Package, "Ein Update")
		if t.Part == string(protocol.PartWU) || t.Name == protocol.CmdWUInstall {
			text += " wird installiert"
		} else {
			text += " wird aktualisiert"
		}
		if t.Total > 0 {
			text += fmt.Sprintf(", %d von %d", t.Index, t.Total)
		}
		return text
	}
	switch t.Part {
	case string(protocol.PartWU):
		return "Windows-Updates werden gesucht"
	case string(protocol.PartReboot):
		return "Neustart wird geprüft"
	}
	if text, ok := taskTexts[t.Name]; ok {
		return text
	}
	return "Ein Auftrag läuft"
}

// Percent ist der Fortschritt der Sicherung, höchstens 99 bis zum Abschluss
// (wie im Webinterface).
func (b Backup) Percent() (int, bool) {
	if b.Progress.Phase != protocol.BackupPhaseFiles || b.Goal <= 0 {
		return 0, false
	}
	return int(min(99, float64(b.Progress.Done.Bytes)/float64(b.Goal)*100)), true
}

var reDrive = regexp.MustCompile(`^[A-Z]:$`)

func (s Snapshot) backupText() string {
	b := s.Backup
	switch {
	case !b.Running:
		return ""
	case b.Stopping:
		return "wird angehalten"
	case b.Progress.Phase == protocol.BackupPhaseCount:
		return "beginnt, Dateien werden gezählt"
	case b.Progress.Phase == protocol.BackupPhaseCommit:
		return "wird abgeschlossen"
	case b.Progress.Phase == "":
		return "beginnt"
	}
	text := "läuft"
	if p, ok := b.Percent(); ok {
		text += fmt.Sprintf(", %d %%", p)
	}
	if b.Remaining > 0 {
		text += ", noch etwa " + spanText(b.Remaining)
	}
	if reDrive.MatchString(b.Progress.Volume) {
		text += " (Laufwerk " + b.Progress.Volume + ")"
	}
	return text
}

func (s Snapshot) lastRunText() string {
	r := s.LastRun
	switch {
	case r == nil:
		return "noch keiner"
	case r.Finished.IsZero() && s.Task != nil && s.Task.Name == protocol.CmdRunNow:
		return "läuft gerade"
	case r.Finished.IsZero():
		return s.when(r.Started, "") + ", unterbrochen"
	case r.OK:
		return s.when(r.Finished, "") + ", erfolgreich"
	}
	return s.when(r.Finished, "") + ", nicht alles hat geklappt"
}

// backupEnds übersetzt, wie ein Versuch endete (backupsvc); Unbekanntes
// heißt „nicht fertig geworden“.
var backupEnds = map[string]string{
	"window_end":   "wird im nächsten Fenster fortgesetzt",
	"battery":      "wegen Akkubetrieb angehalten",
	"metered":      "wegen getakteter Verbindung angehalten",
	"agent_update": "für ein WinFleet-Update angehalten",
	"cancelled":    "vom Administrator abgebrochen",
	"halted":       "angehalten, wartet auf Freigabe",
	"no_space":     "angehalten, kein Platz auf dem Server",
}

func (s Snapshot) lastBackupText() string {
	b := s.Backup
	text := s.when(b.LastDone, "noch keine")
	if b.Last.After(b.LastDone) && b.LastStatus != "done" && b.LastStatus != "" {
		end, ok := backupEnds[b.LastStatus]
		if !ok {
			end = "nicht fertig geworden"
		}
		text += "; letzter Versuch " + s.when(b.Last, "") + ", " + end
	}
	return text
}

func (s Snapshot) details() []Row {
	var out []Row
	row := func(label, text string) { out = append(out, Row{label, text}) }
	if r := s.LastRun; r != nil && !r.Finished.IsZero() {
		code := r.Error
		if code == "" {
			code = "kein Fehler"
		}
		row("Ergebnis des letzten Laufs", clip(join(". ", code, protocol.CleanField(r.Detail)), 600))
	}
	row("Offene Programm-Updates", listText(s.Programs))
	row("Offene Windows-Updates", listText(s.Windows))
	row("Defender", s.defenderText())
	return out
}

func (s Snapshot) defenderText() string {
	d := s.Defender
	switch {
	case d == nil:
		return "noch nicht geprüft"
	case !d.Present:
		return "nicht vorhanden"
	}
	text := "nicht der aktive Virenschutz"
	if d.Active() {
		text = "aktiv"
	}
	if d.RealTime {
		text += ", Echtzeitschutz an"
	} else {
		text += ", Echtzeitschutz aus"
	}
	text += ", Definitionen von " + s.when(d.SignatureUpdated, "unbekannt")
	if d.UpdateError != "" {
		text += ". Letztes Update: " + clip(d.UpdateError, 200)
	}
	return text
}

func listText(names []string) string {
	if len(names) == 0 {
		return "keine bekannt"
	}
	const show = 12
	text := strings.Join(names[:min(show, len(names))], ", ")
	if n := len(names) - show; n > 0 {
		text += fmt.Sprintf(" und %d weitere", n)
	}
	return text
}

func join(sep string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), sep)
}

// rePath erkennt Pfade: Laufwerk, UNC, zwei Trenner.
var rePath = regexp.MustCompile(`[A-Za-z]:[\\/]|\\\\|\\|/.*/`)

// safeName ist ein Name für die Alltagssicht. Namen kommen von Installern und
// gelten als unzuverlässig: Was wie ein Pfad aussieht, ersetzt fallback.
func safeName(name, fallback string) string {
	name = protocol.CleanField(name)
	if name == "" || rePath.MatchString(name) {
		return fallback
	}
	return clip(name, 80)
}

var weekdays = []string{"So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"}

// when ist ein Zeitpunkt in der Zeit des PCs.
func (s Snapshot) when(t time.Time, none string) string {
	if t.IsZero() {
		return none
	}
	t = t.In(s.Loc)
	now := s.Now.In(s.Loc)
	day := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 12, 0, 0, 0, time.UTC) }
	clock := t.Format("15:04")
	switch int(day(t).Sub(day(now)).Hours() / 24) {
	case 0:
		return "heute " + clock
	case -1:
		return "gestern " + clock
	case 1:
		return "morgen " + clock
	}
	if t.Year() != now.Year() {
		return t.Format("02.01.2006 ") + clock
	}
	return weekdays[t.Weekday()] + t.Format(" 02.01. ") + clock
}

// spanText rundet eine Restzeit, damit sie nicht genauer klingt, als sie ist.
func spanText(d time.Duration) string {
	m := int(d.Round(time.Minute).Minutes())
	switch {
	case m <= 1:
		return "1 Minute"
	case m < 60:
		return fmt.Sprintf("%d Minuten", m)
	case m < 90:
		return "1 Stunde"
	}
	return fmt.Sprintf("%d Stunden", (m+30)/60)
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
