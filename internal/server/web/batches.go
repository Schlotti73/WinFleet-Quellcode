package web

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Aktionen: Aufträge, die ein Admin zusammen gestartet hat (etwa „Windows
// Update auf allen PCs“ oder eine Verteilung unter WinFleet-Updates), mit
// einem Balken über den Stand. Der Server merkt sich keine Aktion; sie ergibt
// sich aus den Aufträgen: gleicher Befehl, gleiche Parameter, gleiches Konto
// und höchstens batchGap zwischen zwei Aufträgen.
//
// Sichtbar ist eine Aktion, solange sie läuft (auch wenn nur noch PCs
// warten), nach dem Ende ohne Fehler noch den ganzen Tag oder die
// eingestellte Dauer (settingActionKeep) und mit Fehler, bis jemand sie schließt. Fehler sind
// fehlgeschlagen, abgelehnt und verfallen; abgebrochen ist keiner. Schließen
// steht im Audit-Log (store.ActionDismiss) und gilt für alle Konten.

const batchGap = 2 * time.Minute

// Befehle, die als Aktion erscheinen.
var batchCommands = []protocol.Name{protocol.CmdRunNow, protocol.CmdDefenderUpdate, protocol.CmdAgentUpdate,
	protocol.CmdWingetInstall, protocol.CmdWingetUninstall, protocol.CmdWingetReinstall}

type batch struct {
	ID        string // ID des ersten Auftrags; Ziel beim Schließen
	Name      protocol.Name
	Label     string
	By        string
	Started   time.Time
	Ended     time.Time // Ende des letzten Auftrags, nur wenn nicht Active
	Total     int
	Done      int // erledigt
	Failed    int // fehlgeschlagen oder abgelehnt
	Expired   int // verfallen
	Cancelled int // abgebrochen
	Running   int // zugestellt oder läuft
	Waiting   int // wartet auf Abholung
	Segs      []barSeg
	Summary   string
	Active    bool
	HasError  bool
	Rows      []batchRow // je PC, nach Dringlichkeit

	key  string
	last time.Time // jüngster Auftrag
}

// batchRow ist ein PC in einer Aktion.
type batchRow struct {
	AgentID string
	Host    string
	State   string
	Tone    string
	Error   string
	Detail  string
	Report  string // Lauf-Bericht bei Läufen mit Ergebnis, Paketseite bei Software
	Link    string // Text des Verweises

	rank int
}

// barSeg ist ein Abschnitt des Balkens, in Hundertsteln der Breite.
type barSeg struct {
	X     string `json:"x"`
	W     string `json:"w"`
	Class string `json:"class"`
}

// segCount ist ein Abschnitt vor der Umrechnung: Anzahl und CSS-Klasse.
type segCount struct {
	n     int
	class string
}

// segments rechnet Anzahlen in Abschnitte eines Balkens um, von links nach
// rechts in der gegebenen Reihenfolge. Der Rest bleibt Hintergrund (seg-wait).
func segments(total int, list ...segCount) []barSeg {
	var out []barSeg
	if total <= 0 {
		return out
	}
	x := 0.0
	for _, s := range list {
		if s.n <= 0 {
			continue
		}
		w := float64(s.n) * 100 / float64(total)
		out = append(out, barSeg{X: fmt.Sprintf("%.2f", x), W: fmt.Sprintf("%.2f", w), Class: s.class})
		x += w
	}
	return out
}

// batchKey trennt Aktionen mit verschiedenen Parametern, etwa zwei
// Verteilungen verschiedener Versionen.
func batchKey(j store.Job) (key, label string) {
	key = string(j.Command.Name) + "|" + j.CreatedBy
	switch j.Command.Name {
	case protocol.CmdAgentUpdate:
		var p protocol.AgentUpdateParams
		json.Unmarshal(j.Command.Params, &p)
		return key + "|" + p.Version, "Agent-Update " + p.Version
	case protocol.CmdDefenderUpdate:
		return key, "Defender-Update"
	case protocol.CmdWingetInstall, protocol.CmdWingetUninstall, protocol.CmdWingetReinstall:
		var p protocol.PackageParams
		json.Unmarshal(j.Command.Params, &p)
		return key + "|" + p.ID, commandLabel[j.Command.Name] + " " + p.ID
	case protocol.CmdRunNow:
		var p protocol.RunNowParams
		json.Unmarshal(j.Command.Params, &p)
		parts := make([]string, 0, len(p.Parts))
		has := map[protocol.Part]bool{}
		for _, x := range p.Parts {
			parts = append(parts, string(x))
			has[x] = true
		}
		if len(p.Updates) > 0 {
			// Je PC können andere Updates gewählt sein, es bleibt eine Aktion.
			return key + "|auswahl", "Ausgewählte Windows-Updates"
		}
		slices.Sort(parts)
		label = "Lauf"
		switch {
		case has[protocol.PartWU] && !has[protocol.PartWinget]:
			label = "Windows Update"
		case has[protocol.PartWinget] && !has[protocol.PartWU]:
			label = "Programme (winget)"
		case has[protocol.PartWinget] && has[protocol.PartWU]:
			label = "Programme und Windows Update"
		}
		return key + "|" + strings.Join(parts, ","), label
	}
	return key, string(j.Command.Name)
}

// jobOutcome ordnet einen Auftrag ein: Zustand für die Zeile, Rang für die
// Sortierung (Fehler zuerst) und sein Ende.
func jobOutcome(j store.Job, now time.Time) (status string, rank int, end time.Time) {
	status = j.Status
	if status == "pending" && !j.Command.ExpiresAt.IsZero() && now.After(j.Command.ExpiresAt) {
		status = "expired" // verfallen, nur noch nicht vom Server umgestellt
	}
	switch status {
	case "failed", "rejected", "expired":
		rank = 0
	case "delivered", "accepted":
		rank = 1
	case "pending":
		rank = 2
	case "cancelled":
		rank = 3
	default: // done
		rank = 4
	}
	switch status {
	case "expired":
		end = j.Command.ExpiresAt
	case "rejected":
		end = cmp.Or(j.AckedAt, j.FinishedAt, j.Command.IssuedAt)
	default:
		end = cmp.Or(j.FinishedAt, j.AckedAt, j.Command.IssuedAt)
	}
	return status, rank, end
}

// groupBatches fasst Aufträge (älteste zuerst) zu Aktionen zusammen und
// liefert sie neueste zuerst. names ordnet Agent-IDs Rechnernamen zu.
func groupBatches(jobs []store.Job, names map[string]string, now time.Time) []batch {
	var out []batch
	open := map[string]int{}
	for _, j := range jobs {
		key, label := batchKey(j)
		i, ok := open[key]
		if !ok || j.Command.IssuedAt.Sub(out[i].last) > batchGap {
			out = append(out, batch{ID: j.Command.ID, Name: j.Command.Name, Label: label, By: j.CreatedBy,
				Started: j.Command.IssuedAt, key: key})
			i = len(out) - 1
			open[key] = i
		}
		b := &out[i]
		b.last = j.Command.IssuedAt
		b.Total++
		status, rank, end := jobOutcome(j, now)
		if end.After(b.Ended) {
			b.Ended = end
		}
		switch status {
		case "done":
			b.Done++
		case "failed", "rejected":
			b.Failed++
		case "expired":
			b.Expired++
		case "cancelled":
			b.Cancelled++
		case "delivered", "accepted":
			b.Running++
		default:
			b.Waiting++
		}
		row := batchRow{AgentID: j.AgentID, Host: names[j.AgentID], State: jobState(status), Tone: jobTone(status),
			Error: j.Error, Detail: j.Detail, rank: rank}
		if row.Host == "" {
			row.Host = j.AgentID
		}
		if status == "expired" {
			row.Tone = "t-err"
		}
		if j.Command.Name == protocol.CmdRunNow && (status == "done" || status == "failed") {
			row.Report, row.Link = "/laeufe/"+j.Command.ID, "Bericht"
		}
		if isSoftwareJob(j.Command.Name) {
			var p protocol.PackageParams
			if json.Unmarshal(j.Command.Params, &p) == nil && p.ID != "" {
				row.Report, row.Link = "/software/paket/"+url.PathEscape(p.ID), "Paket"
			}
		}
		b.Rows = append(b.Rows, row)
	}
	for i := range out {
		out[i].finish()
	}
	slices.Reverse(out)
	return out
}

// isSoftwareJob: Installieren, Entfernen, Uninstall-Install.
func isSoftwareJob(n protocol.Name) bool {
	return n == protocol.CmdWingetInstall || n == protocol.CmdWingetUninstall || n == protocol.CmdWingetReinstall
}

func (b *batch) finish() {
	b.Active = b.Running+b.Waiting > 0
	b.HasError = b.Failed+b.Expired > 0
	if b.Active {
		b.Ended = time.Time{}
	}
	slices.SortStableFunc(b.Rows, func(x, y batchRow) int {
		return cmp.Or(cmp.Compare(x.rank, y.rank), strings.Compare(strings.ToLower(x.Host), strings.ToLower(y.Host)))
	})
	if b.Total == 1 && len(b.Rows) == 1 {
		b.Label += " · " + b.Rows[0].Host
	} else {
		b.Label += fmt.Sprintf(" auf %d PCs", b.Total)
	}
	b.Segs = segments(b.Total, segCount{b.Done, "seg-ok"}, segCount{b.Failed + b.Expired, "seg-err"}, segCount{b.Cancelled, "seg-gone"},
		segCount{b.Running, "seg-run"})
	parts := []string{fmt.Sprintf("%d von %d erledigt", b.Done, b.Total)}
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			parts = append(parts, "1 "+one)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(b.Running, "läuft", "laufen")
	add(b.Waiting, "wartet", "warten")
	add(b.Failed, "fehlgeschlagen", "fehlgeschlagen")
	add(b.Expired, "verfallen", "verfallen")
	add(b.Cancelled, "abgebrochen", "abgebrochen")
	b.Summary = strings.Join(parts, " · ")
}

// visible meldet, ob die Aktion zu sehen ist. dismissed ist der letzte
// Zeitpunkt, zu dem sie geschlossen wurde (oder null). Kam danach noch ein
// Auftrag dazu, gilt das Schließen nicht mehr. since: Ohne Fehler ist sie zu
// sehen, wenn sie danach endete (actionsSince).
func (b batch) visible(since, dismissed time.Time) bool {
	switch {
	case b.Active:
		return true
	case !dismissed.IsZero() && !dismissed.Before(b.last):
		return false
	case b.HasError:
		return true
	}
	return !b.Ended.Before(since)
}

// fleetBusy meldet, ob der Befehl gerade auf mehreren PCs zugleich läuft oder
// wartet; pcs ist die Zahl der aktiven PCs. So lange sind die Knöpfe für alle
// PCs gesperrt. Ein Lauf auf einem einzelnen von mehreren PCs sperrt sie nicht;
// die Bestätigung überspringt ihn.
func fleetBusy(list []batch, name protocol.Name, pcs int) bool {
	return slices.ContainsFunc(list, func(b batch) bool { return b.Active && b.Name == name && (b.Total > 1 || pcs <= 1) })
}

// batchLookback: so weit zurück sucht die Übersicht Aktionen. Eine Aktion
// mit Fehler bleibt stehen, bis jemand sie schließt, längstens bis der
// Server ihre Aufträge löscht (store.RunRetention).
const batchLookback = store.RunRetention

// loadBatches liefert die sichtbaren Aktionen, neueste zuerst.
func (s *Server) loadBatches(ctx context.Context, f fleet, names []protocol.Name) ([]batch, error) {
	now := s.Now()
	lookback := now.Add(-batchLookback)
	jobs, err := s.Store.RecentJobs(ctx, lookback, names, 20000)
	if err != nil {
		return nil, err
	}
	dismissed, err := s.Store.DismissedActions(ctx, lookback)
	if err != nil {
		return nil, err
	}
	since, err := s.actionsSince(ctx, now)
	if err != nil {
		return nil, err
	}
	host := map[string]string{}
	for _, p := range f.PCs {
		host[p.ID] = p.Hostname
	}
	var out []batch
	for _, b := range groupBatches(jobs, host, now) {
		if b.visible(since, dismissed[b.ID]) {
			out = append(out, b)
		}
	}
	return out, nil
}
