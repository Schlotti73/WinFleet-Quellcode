package web

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Schwellen für die Zustände. Der Agent hält eine Anfrage bis zu einer
// Minute offen und meldet sich danach neu.
const (
	offlineAfter = 10 * time.Minute
	longOffline  = 7 * 24 * time.Hour
	// wuStale: So lange darf ein PC ohne erfolgreichen Durchgang Windows
	// Update bleiben (E19). Windows installiert dann nicht mehr selbst.
	wuStale = 14 * 24 * time.Hour
	// searchStale: Ab diesem Alter gilt eine Suche nach Updates nicht mehr
	// als aktueller Stand (E34); gesucht wird täglich.
	searchStale = 3 * 24 * time.Hour
)

// pcRow ist ein PC mit allem, was Übersicht und Liste zeigen.
type pcRow struct {
	store.Agent
	Group        string
	State        string
	Tone         string
	Updates      int // ohne ausgenommene Pakete
	Excluded     int // Updates, die eine Ausnahme sperrt
	NotUpdatable int
	Windows      int  // Windows-Updates im Umfang, ohne ausgenommene (E34)
	WindowsExcl  int  // Windows-Updates, die eine KB-Ausnahme sperrt
	WindowsExtra int  // Treiber, optionale und Funktionsupdates, nur auf Auswahl (E48)
	WindowsKnown bool // mindestens eine erfolgreiche Suche
	LastRun      string
	LastRunTone  string
	LastRunID    string // gesetzt, wenn es zum letzten Lauf einen Bericht gibt
	Outdated     bool
	BackingUp    bool // eine Sicherung läuft (E35)
	Issues       []issue
}

// issue ist ein Eintrag in „Braucht Aufmerksamkeit“.
type issue struct {
	rank  int // kleiner ist dringender
	Kind  string
	Tone  string
	PC    string
	ID    string
	Text  string
	Code  string // Fehlercode, im Original lesbar
	Cmd   string // Befehl zum Kopieren (pre.cmd)
	Since time.Time
	Href  string // Bericht oder Seite mit Einzelheiten
	Link  string // Text des Verweises
}

// tile ist eine Kennzahl oben in der Übersicht.
// Href ist die Seite mit den Einzelheiten, leer ohne.
type tile struct{ Label, Value, Sub, Href string }

// fleet ist der aufbereitete Stand aller PCs.
type fleet struct {
	PCs       []pcRow
	Attention []issue
	Tiles     []tile
	Groups    []store.Group
	Newest    string
	Approved  string           // freigegebene Agent-Version, sonst leer
	Backups   []backupProgress // laufende Sicherungen (E35)
	Maint     *maintNow        // laufende Wartung des Repositorys, sonst nil
}

// markBackingUp trägt „Sicherung läuft“ ein, wo nichts Dringenderes steht.
func (f *fleet) markBackingUp() {
	running := map[string]bool{}
	for _, b := range f.Backups {
		running[b.AgentID] = true
	}
	for i := range f.PCs {
		p := &f.PCs[i]
		if p.BackingUp = running[p.ID]; p.BackingUp && p.State == "Online" {
			p.State, p.Tone = "Sicherung läuft", "t-run"
		}
	}
}

// version zerlegt "0.4.0" in Zahlen; nil, wenn es keine reine Versionsnummer
// ist.
func version(s string) []int {
	parts := strings.Split(strings.TrimSpace(s), ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func olderVersion(a, b []int) bool {
	return slices.Compare(a, b) < 0
}

// buildFleet leitet Zustände, Aufmerksamkeitsliste und Kennzahlen ab.
// Veraltet heißt ohne freigegebenes Release: älter als der neueste Agent,
// der sich gemeldet hat.
func buildFleet(agents []store.Agent, stats map[string]store.AgentStats, groups []store.Group, now time.Time) fleet {
	return buildFleetFor(agents, stats, nil, groups, now, "", nil)
}

// serverBackupStale: So alt darf die letzte Sicherung des Servers sein (I8).
const serverBackupStale = 48 * time.Hour

// serverBackupIssue meldet eine fehlende oder veraltete Sicherung des
// Servers. last ist der letzte Audit-Eintrag server.backup, null ohne.
func serverBackupIssue(last, now time.Time) (issue, bool) {
	is := issue{rank: 2, Kind: "Serversicherung veraltet", Tone: "t-warn", PC: "Server", Cmd: "winfleet-server backup-schedule -dir <ordner>"}
	switch {
	case last.IsZero():
		is.Text = "Der Server wurde noch nie gesichert; ohne Sicherung sind CA-Schlüssel und Datenbank bei einem Ausfall verloren"
	case now.Sub(last) > serverBackupStale:
		is.Text = fmt.Sprintf("Letzte Sicherung des Servers vor %d Tagen", int(now.Sub(last).Hours()/24))
		is.Since = last
	default:
		return issue{}, false
	}
	return is, true
}

// buildFleetFor: Mit einer freigegebenen Version (M8) heißt veraltet: älter
// als diese.
// excluded zählt je PC die Updates, die eine Ausnahme sperrt; sie gelten
// nicht als offen. server sind Hinweise zum Server selbst, ohne PC.
func buildFleetFor(agents []store.Agent, stats map[string]store.AgentStats, excluded map[string]excludedCounts, groups []store.Group, now time.Time, approved string, server []issue) fleet {
	f := fleet{Groups: groups, Approved: approved, Attention: slices.Clone(server)}
	names := map[int64]string{}
	for _, g := range groups {
		names[g.ID] = g.Name
	}
	var newest []int
	if v := version(approved); v != nil {
		newest, f.Newest = v, approved
	} else {
		for _, a := range agents {
			if v := version(a.AgentVersion); a.Status == store.StatusActive && v != nil && olderVersion(newest, v) {
				newest, f.Newest = v, a.AgentVersion
			}
		}
	}
	online, active, reboots := 0, 0, 0
	var programs, windows updateCount
	for _, a := range agents {
		st := stats[a.ID]
		r := pcRow{Agent: a, Group: names[a.GroupID], Updates: st.Updates - excluded[a.ID].Packages, Excluded: excluded[a.ID].Packages, NotUpdatable: st.NotUpdatable}
		var searched time.Time
		if u := a.Updates; u != nil && !u.CheckedAt.IsZero() {
			searched, r.WindowsKnown = u.CheckedAt, true
			for _, p := range u.Updates {
				if p.Skipped == "" {
					r.Windows++
				}
			}
			r.WindowsExcl, r.WindowsExtra = excluded[a.ID].Windows, excluded[a.ID].Extra
			r.Windows -= r.WindowsExcl
		}
		v := version(a.AgentVersion)
		r.Outdated = v != nil && newest != nil && olderVersion(v, newest)
		seen := now.Sub(a.LastSeen)
		offline := a.LastSeen.IsZero() || seen > offlineAfter
		failed := st.LastRun.Status == "failed"
		if st.LastRun.Command.ID != "" {
			r.LastRun, r.LastRunTone = describeRun(st.LastRun)
			if st.LastRun.Status == "done" || st.LastRun.Status == "failed" {
				r.LastRunID = st.LastRun.Command.ID
			}
		}
		var href, link string
		add := func(rank int, kind, tone, text, code string, since time.Time) {
			r.Issues = append(r.Issues, issue{rank: rank, Kind: kind, Tone: tone, PC: a.Hostname, ID: a.ID, Text: text, Code: code, Since: since, Href: href, Link: link})
			href, link = "", ""
		}
		switch {
		case a.Status == store.StatusRevoked:
			r.State, r.Tone = "Gesperrt", "t-err"
		case len(st.Alerts) > 0:
			r.State, r.Tone = "Programm fehlt", "t-crit"
		case offline && (a.LastSeen.IsZero() || seen > longOffline):
			r.State, r.Tone = "Lange offline", "t-off"
		case offline:
			r.State, r.Tone = "Offline", "t-off"
		case a.Busy:
			r.State, r.Tone = "Lauf läuft", "t-run"
		case failed:
			r.State, r.Tone = "Lauf fehlgeschlagen", "t-err"
		case a.RebootPending:
			r.State, r.Tone = "Neustart ausstehend", "t-warn"
		case r.Outdated:
			r.State, r.Tone = "Agent veraltet", "t-warn"
		default:
			r.State, r.Tone = "Online", "t-ok"
		}
		if a.Status == store.StatusActive {
			active++
			if !offline {
				online++
			}
			programs.add(r.Updates, a.InventoryAt, now)
			windows.add(r.Windows, searched, now)
			for _, al := range st.Alerts {
				name := al.Name
				if name == "" {
					name = al.PackageID
				}
				text := name + " fehlt nach einem Auftrag"
				if al.Kind == store.AlertInterrupted {
					text = "Uninstall-Install von " + name + " wurde unterbrochen; das Programm kann fehlen"
				}
				href, link = "/software/paket/"+url.PathEscape(al.PackageID), "Paket"
				add(0, "Programm fehlt", "t-crit", text, "", al.CreatedAt)
			}
			if failed {
				text := "Letzter Lauf fehlgeschlagen"
				if st.LastRun.Detail != "" {
					text += ": " + clipText(st.LastRun.Detail, 160)
				}
				href, link = "/laeufe/"+st.LastRun.Command.ID, "Bericht"
				add(1, "Lauf fehlgeschlagen", "t-err", text, st.LastRun.Error, st.LastRun.FinishedAt)
			}
			if a.RebootPending {
				href, link = "/pcs/"+a.ID+"/neustart", "Neustart …"
				add(2, "Neustart ausstehend", "t-warn", "Windows wartet auf einen Neustart", "", time.Time{})
				reboots++
			}
			if a.Deferrals > 0 {
				add(2, "Verschoben", "t-warn", fmt.Sprintf("Geplanter Lauf %d-mal verschoben, weil jemand angemeldet war", a.Deferrals), "", time.Time{})
			}
			if offline && (a.LastSeen.IsZero() || seen > longOffline) {
				add(3, "Lange offline", "t-off", "Kein Kontakt seit über 7 Tagen; Aufträge verfallen nach ihrer Laufzeit", "", a.LastSeen)
			}
			if text, since, ok := wuOverdue(st.LastWUSuccess, a.EnrolledAt, now); ok {
				href, link = "/laeufe?pc="+a.ID, "Läufe"
				add(3, "Windows Update überfällig", "t-warn", text, "", since)
			}
			if u := a.AutoUpdate; u != nil && u.State == protocol.AutoUpdateFailed {
				href, link = "/pcs/"+a.ID+"#windows-update", "Windows Update"
				add(2, "Automatik von Windows an", "t-warn", "WinFleet kann die automatische Installation durch Windows nicht abschalten; Windows installiert dann auch außerhalb des Wartungsfensters", "", u.CheckedAt)
			}
			if !offline {
				for _, d := range defenderIssues(a.Defender, now) {
					href, link = "/pcs/"+a.ID+"#defender", "Defender"
					add(d.rank, d.Kind, d.Tone, d.Text, d.Code, d.Since)
				}
			}
			if r.Outdated {
				text := fmt.Sprintf("Agent %s, neuester ist %s", a.AgentVersion, f.Newest)
				if f.Approved != "" {
					text = fmt.Sprintf("Agent %s, freigegeben ist %s", a.AgentVersion, f.Approved)
				}
				href, link = pathUpdates+"#verteilen", "WinFleet-Updates"
				add(4, "Agent veraltet", "t-warn", text, "", time.Time{})
			}
		}
		f.Attention = append(f.Attention, r.Issues...)
		f.PCs = append(f.PCs, r)
	}
	slices.SortStableFunc(f.Attention, func(a, b issue) int { return a.rank - b.rank })
	needs := map[string]bool{}
	for _, i := range f.Attention {
		needs[i.ID] = true
	}
	f.Tiles = []tile{
		{"Braucht Aufmerksamkeit", strconv.Itoa(len(needs)), plural(len(f.Attention), "Hinweis", "Hinweise"), ""},
		{"Online", fmt.Sprintf("%d von %d", online, active), "aktive PCs", ""},
		windows.tile("Offene Windows-Updates", "/offene-updates#windows"),
		programs.tile("Offene Programm-Updates", "/offene-updates#programme"),
		{"Neustart ausstehend", strconv.Itoa(reboots), plural(reboots, "PC", "PCs"), ""},
	}
	return f
}

// updateCount zählt offene Updates über alle aktiven PCs. stale sind PCs ohne
// Suche in den letzten Tagen: Eine 0 soll nicht so aussehen, als sei alles
// aktuell, wenn niemand gesucht hat.
type updateCount struct{ updates, pcs, stale int }

func (c *updateCount) add(n int, searched, now time.Time) {
	if n > 0 {
		c.updates += n
		c.pcs++
	}
	if searched.IsZero() || now.Sub(searched) > searchStale {
		c.stale++
	}
}

func (c updateCount) tile(label, href string) tile {
	sub := "auf " + plural(c.pcs, "PC", "PCs")
	if c.stale > 0 {
		sub += ", " + plural(c.stale, "PC", "PCs") + " ohne aktuelle Suche"
	}
	return tile{label, strconv.Itoa(c.updates), sub, href}
}

// wuOverdue meldet einen PC, der seit 14 Tagen keinen erfolgreichen
// Durchgang Windows Update hatte (E19). Ohne einen solchen zählt die Zeit ab
// dem Beitritt, damit ein neuer PC nicht sofort auffällt.
func wuOverdue(last, enrolled, now time.Time) (string, time.Time, bool) {
	since := last
	if since.IsZero() {
		since = enrolled
	}
	if since.IsZero() || now.Sub(since) <= wuStale {
		return "", time.Time{}, false
	}
	if last.IsZero() {
		return "Seit dem Beitritt vor über 14 Tagen kein erfolgreicher Windows-Update-Lauf", since, true
	}
	return "Kein erfolgreicher Windows-Update-Lauf seit über 14 Tagen, zuletzt am " + last.Local().Format("02.01.2006"), since, true
}

// defenderIssues prüft den Defender-Stand aus dem Heartbeat (E20): aus oder
// nicht der aktive Virenschutz, Echtzeitschutz aus, Definitionen älter als
// drei Tage. Ohne Stand (älterer Agent) gibt es keinen Hinweis.
func defenderIssues(d *protocol.DefenderStatus, now time.Time) []issue {
	if d == nil {
		return nil
	}
	off := func(text string) []issue {
		return []issue{{rank: 1, Kind: "Defender aus", Tone: "t-err", Text: text}}
	}
	switch {
	case !d.Present:
		return off("Microsoft Defender ist nicht abfragbar")
	case !d.Active():
		text := "Defender ist nicht der aktive Virenschutz"
		if d.Mode != "" && !strings.EqualFold(d.Mode, protocol.DefenderModeNormal) {
			text += " (Modus " + d.Mode + ")"
		}
		return off(text)
	case !d.RealTime:
		return off("Echtzeitschutz von Defender ist aus")
	}
	var text string
	switch {
	case d.SignatureUpdated.IsZero():
		text = "Zeitpunkt der Definitionen unbekannt, vermutlich fehlen sie"
	case d.SignatureAge(now) <= protocol.DefenderStaleAfter:
		return nil
	default:
		text = fmt.Sprintf("Definitionen %d Tage alt", int(d.SignatureAge(now)/(24*time.Hour)))
	}
	if d.SignatureVersion != "" {
		text += " (" + d.SignatureVersion + ")"
	}
	if d.UpdateError != "" {
		text += "; letzter Update-Versuch: " + clipText(d.UpdateError, 160)
	}
	return []issue{{rank: 3, Kind: "Defender veraltet", Tone: "t-warn", Text: text, Since: d.SignatureUpdated}}
}

func describeRun(j store.Job) (string, string) {
	at := j.FinishedAt
	if at.IsZero() {
		at = j.Command.IssuedAt
	}
	state, tone := j.Status, "t-off"
	switch j.Status {
	case "done":
		state, tone = "erfolgreich", "t-ok"
	case "failed":
		state, tone = "fehlgeschlagen", "t-err"
	case "pending", "delivered":
		state, tone = "wartet", "t-off"
	case "accepted":
		state, tone = "läuft", "t-run"
	case "expired":
		state, tone = "verfallen", "t-off"
	case "cancelled":
		state, tone = "abgebrochen", "t-off"
	case "rejected":
		state, tone = "abgelehnt", "t-err"
	}
	return at.Local().Format("02.01. 15:04") + ", " + state, tone
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func clipText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// ago beschreibt einen Zeitpunkt relativ zu now.
func ago(now, t time.Time) string {
	if t.IsZero() {
		return "nie"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return t.Local().Format("02.01.2006 15:04")
	case d < time.Minute:
		return "gerade eben"
	case d < time.Hour:
		return fmt.Sprintf("vor %d min", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("vor %d h", int(d.Hours()))
	default:
		return t.Local().Format("02.01.2006 15:04")
	}
}

func (s *Server) loadFleet(ctx context.Context) (fleet, error) {
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return fleet{}, err
	}
	stats, err := s.Store.Stats(ctx)
	if err != nil {
		return fleet{}, err
	}
	groups, err := s.Store.ListGroups(ctx)
	if err != nil {
		return fleet{}, err
	}
	approved, err := s.Store.ApprovedVersion(ctx)
	if err != nil {
		return fleet{}, err
	}
	excluded, err := s.excludedUpdates(ctx, agents, stats)
	if err != nil {
		return fleet{}, err
	}
	now := s.Now()
	var server []issue
	last, err := s.Store.LastAudit(ctx, "server.backup")
	if err != nil {
		return fleet{}, err
	}
	if is, ok := serverBackupIssue(last, now); ok {
		server = append(server, is)
	}
	names := map[string]string{}
	for _, a := range agents {
		names[a.ID] = a.Hostname
	}
	server = append(server, backupIssues(s.backupProblems(now, func(id string) string {
		if n := names[id]; n != "" {
			return n
		}
		return "PC " + id[:min(8, len(id))]
	}, false))...)
	// „Sicherung überfällig“ (I15) beim PC, ohne den Index zu öffnen.
	if ov, err := backuprun.FindOverdue(ctx, s.Store, now); err == nil {
		for _, o := range ov {
			server = append(server, issue{rank: 2, Kind: "Datensicherung", Tone: "t-warn", PC: o.Hostname, ID: o.AgentID, Text: o.Text(now), Since: o.Since})
		}
	}
	// Angehaltene Läufe warten auf die Freigabe (I23).
	if hs, err := backuprun.FindHalted(ctx, s.Store); err == nil {
		for _, h := range hs {
			server = append(server, issue{rank: 2, Kind: "Datensicherung", Tone: "t-warn", PC: h.Hostname, ID: h.AgentID, Text: backuprun.HaltedText, Since: h.Since,
				Href: "/pcs/" + h.AgentID + "#sicherung", Link: "zur Freigabe"})
		}
	}
	// Markierungsdateien warten auf eine Entscheidung (I13).
	if ms, err := s.markerIssues(ctx, agents); err == nil {
		server = append(server, ms...)
	}
	f := buildFleetFor(agents, stats, excluded, groups, now, approved, server)
	f.Backups = s.activeBackups(ctx, agents, "")
	f.Maint = s.maintenance()
	f.markBackingUp()
	return f, nil
}

// excludedCounts sind die ausgenommenen Updates eines PCs. Extra zählt
// daneben, was WinFleet nur auf Auswahl installiert, ohne Ausgenommenes.
type excludedCounts struct{ Packages, Windows, Extra int }

// excludedUpdates zählt je PC die Updates, die nach seiner aufgelösten
// Policy ausgenommen sind. Es gilt dieselbe Prüfung wie im Agent
// (Policy.Excluded), damit Übersicht und Lauf übereinstimmen.
func (s *Server) excludedUpdates(ctx context.Context, agents []store.Agent, stats map[string]store.AgentStats) (map[string]excludedCounts, error) {
	out := map[string]excludedCounts{}
	var pd policy.Data
	loaded := false
	now := s.Now()
	for _, a := range agents {
		ids := stats[a.ID].UpdateIDs
		var windows []protocol.PendingUpdate
		if a.Updates != nil {
			windows = a.Updates.Updates
		}
		if len(ids) == 0 && len(windows) == 0 {
			continue
		}
		if !loaded {
			var err error
			if pd, err = policy.Load(ctx, s.Store); err != nil {
				return nil, err
			}
			loaded = true
		}
		pol := pd.For(a, now).Policy
		var n excludedCounts
		for _, id := range ids {
			if ok, _ := pol.Excluded(protocol.ExclusionPackage, id, now); ok {
				n.Packages++
			}
		}
		for _, u := range windows {
			switch ok, _ := pol.ExcludedUpdate(u, now); {
			case ok && u.Skipped == "":
				n.Windows++
			case !ok && u.Skipped != "":
				n.Extra++
			}
		}
		out[a.ID] = n
	}
	return out, nil
}
