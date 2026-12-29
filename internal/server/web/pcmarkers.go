package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Markierungsdateien .winfleet-nobackup im PC-Detail (I13): Jeder, der in
// einen Ordner schreiben darf, kann eine ablegen. Sie wirkt erst, wenn ein
// Admin sie hier mit seinem Passwort bestätigt; bis dahin wird der Ordner
// gesichert. Pfad und Inhalt kommen vom PC und gelten als unzuverlässig.

// markerListMax begrenzt die Listen ohne Knöpfe.
const markerListMax = 20

type pcMarkers struct {
	Rows    []markerRow
	Pending int
	Server  []string // vom Server ausgenommen, nicht zurücknehmbar
	Invalid []string // zu groß oder nicht lesbar, Ordner gesichert
	// Weitere über markerListMax hinaus.
	MoreServer, MoreInvalid int
}

type markerRow struct {
	Marker      protocol.Marker
	Place       string // Ordner, wie der PC ihn nennt
	Content     string
	State, Tone string
	Pending     bool
	Confirmed   bool
	Missing     bool   // bestätigt, aber die Datei fehlt
	Broad       string // Hinweis bei ganzem Laufwerk oder Profil
	Files       int64
	Bytes       int64
	SeenAt      time.Time
	ChangedAt   time.Time
	ChangedBy   string
}

type markerID struct{ volume, path, sha string }

func markerIDOf(m protocol.Marker) markerID {
	return markerID{m.Volume, strings.ToLower(m.Path), m.SHA256}
}

// visibleText macht Steuerzeichen und unsichtbare Zeichen sichtbar, damit
// weder Pfad noch Begründung etwas anderes zeigen, als dort steht (etwa mit
// umgekehrter Schreibrichtung). lines lässt Zeilenumbrüche stehen.
func visibleText(s string, lines bool) string {
	if lines {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && lines:
			b.WriteRune(r)
		case r < 0x20:
			b.WriteRune(0x2400 + r)
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, "[U+%04X]", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// markerPlace ist der Ordner für die Anzeige; ohne bekannten Laufwerks-
// buchstaben steht die Volume-GUID davor.
func markerPlace(volume, label, path string) string {
	if label == "" {
		label = "{" + volume + "}"
	}
	return visibleText(label+path, false)
}

// markerBroad ist der Hinweis, wenn eine Markierung ein ganzes Laufwerk oder
// Profil aus der Sicherung nimmt; sonst leer.
func markerBroad(path string) string {
	parts := strings.Split(strings.Trim(path, `\`), `\`)
	switch {
	case parts[0] == "":
		return "das ganze Laufwerk"
	case !strings.EqualFold(parts[0], "Users") || len(parts) > 2:
		return ""
	case len(parts) == 1:
		return "alle Benutzerprofile"
	}
	return "das ganze Benutzerprofil " + visibleText(parts[1], false)
}

// loadPCMarkers verbindet die gespeicherten Markierungen des PCs mit dem
// Bericht seines letzten Stands.
func (s *Server) loadPCMarkers(ctx context.Context, agentID string, rep []protocol.BackupMarker) (pcMarkers, error) {
	var v pcMarkers
	list, err := s.Store.BackupMarkers(ctx, agentID)
	if err != nil {
		return v, err
	}
	reported := map[markerID]protocol.BackupMarker{}
	for _, m := range rep {
		reported[markerIDOf(protocol.Marker{Volume: m.Volume, Path: m.Path, SHA256: m.SHA256})] = m
	}
	own := map[markerID]bool{}
	for _, m := range list {
		id := markerIDOf(m.Marker)
		own[id] = true
		row := markerRow{Marker: m.Marker, Place: markerPlace(m.Marker.Volume, m.Label, m.Marker.Path), Content: visibleText(m.Content, true),
			Broad: markerBroad(m.Marker.Path), Files: m.Files, Bytes: m.Bytes, SeenAt: m.SeenAt, ChangedAt: m.ConfirmedAt, ChangedBy: m.ConfirmedBy}
		r, found := reported[id]
		if found && r.State != protocol.MarkerMissing {
			row.Files, row.Bytes = r.Files, r.Bytes
		}
		switch m.State {
		case store.MarkerPending:
			row.State, row.Tone, row.Pending = "wartet, wird gesichert", "t-warn", true
			v.Pending++
		case store.MarkerConfirmed:
			row.State, row.Tone, row.Confirmed = "bestätigt, ausgenommen", "t-ok", true
			if found && r.State == protocol.MarkerMissing {
				row.State, row.Tone, row.Missing = "bestätigt, Datei fehlt, wird gesichert", "t-warn", true
			}
		default:
			row.State, row.Tone = "abgelehnt, wird gesichert", "t-off"
		}
		v.Rows = append(v.Rows, row)
	}
	// Was eine Entscheidung braucht, steht oben.
	slices.SortStableFunc(v.Rows, func(a, b markerRow) int {
		rank := func(m markerRow) int {
			switch {
			case m.Pending:
				return 0
			case m.Missing:
				return 1
			case m.Confirmed:
				return 2
			}
			return 3
		}
		return rank(a) - rank(b)
	})
	srv, err := s.Store.BackupMarkers(ctx, "")
	if err != nil {
		return v, err
	}
	server := map[markerID]bool{}
	for _, m := range srv {
		server[markerIDOf(m.Marker)] = true
	}
	add := func(list *[]string, more *int, m protocol.BackupMarker) {
		if len(*list) >= markerListMax {
			*more++
			return
		}
		*list = append(*list, markerPlace(m.Volume, m.Label, m.Path))
	}
	for _, m := range rep {
		id := markerIDOf(protocol.Marker{Volume: m.Volume, Path: m.Path, SHA256: m.SHA256})
		switch {
		case m.State == protocol.MarkerInvalid:
			add(&v.Invalid, &v.MoreInvalid, m)
		case m.State == protocol.MarkerConfirmed && server[id] && !own[id]:
			add(&v.Server, &v.MoreServer, m)
		}
	}
	return v, nil
}

// markerIssuesMax: So viele wartende Markierungen je PC stehen einzeln in der
// Übersicht; ein PC mit sehr vielen soll sie nicht füllen.
const markerIssuesMax = 3

// markerIssues sind die wartenden Markierungen für „Braucht Aufmerksamkeit“.
func (s *Server) markerIssues(ctx context.Context, agents []store.Agent) ([]issue, error) {
	list, err := s.Store.BackupMarkers(ctx, "*")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, a := range agents {
		if a.Status != store.StatusRevoked {
			names[a.ID] = a.Hostname
		}
	}
	base := func(id string) issue {
		return issue{rank: 3, Kind: "Datensicherung", Tone: "t-warn", PC: names[id], ID: id, Href: "/pcs/" + id + "#markierungen", Link: "bestätigen oder ablehnen"}
	}
	var out []issue
	count := map[string]int{}
	var order []string
	for _, m := range list {
		if m.State != store.MarkerPending || names[m.AgentID] == "" {
			continue
		}
		if count[m.AgentID]++; count[m.AgentID] == 1 {
			order = append(order, m.AgentID)
		}
		if count[m.AgentID] > markerIssuesMax {
			continue
		}
		is := base(m.AgentID)
		is.Since = m.SeenAt
		is.Text = fmt.Sprintf("Markierungsdatei wartet auf Bestätigung: %s, %s", clipText(markerPlace(m.Marker.Volume, m.Label, m.Marker.Path), 200), size(m.Bytes))
		if b := markerBroad(m.Marker.Path); b != "" {
			is.Text += ", nähme " + b + " aus der Sicherung"
		}
		if c := strings.TrimSpace(m.Content); c != "" {
			is.Text += ". Begründung: " + clipText(visibleText(strings.Join(strings.Fields(c), " "), false), 120)
		}
		out = append(out, is)
	}
	for _, id := range order {
		if n := count[id] - markerIssuesMax; n > 0 {
			is := base(id)
			is.Text = plural(n, "weitere Markierungsdatei wartet", "weitere Markierungsdateien warten") + " auf Bestätigung"
			out = append(out, is)
		}
	}
	return out, nil
}

// postBackupMarker entscheidet über eine Markierung: bestätigen, ablehnen,
// die Bestätigung zurücknehmen oder den Eintrag löschen. Bestätigen und
// Ablehnen brauchen das Passwort (I16). Zurücknehmen und Löschen nicht, denn
// danach wird der Ordner wieder gesichert.
func (s *Server) postBackupMarker(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	m := protocol.Marker{Volume: r.PostFormValue("volume"), Path: r.PostFormValue("pfad"), SHA256: r.PostFormValue("sha256")}
	list, err := s.Store.BackupMarkers(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(x store.BackupMarker) bool { return markerIDOf(x.Marker) == markerIDOf(m) })
	if id == "" || i < 0 {
		s.renderError(w, r, http.StatusNotFound, "Diese Markierung gibt es bei diesem PC nicht mehr.")
		return
	}
	cur := list[i]
	place := markerPlace(cur.Marker.Volume, cur.Label, cur.Marker.Path)
	cancel := "/pcs/" + id + "#markierungen"
	var ok string
	switch r.PostFormValue("aktion") {
	case "bestaetigen":
		what := "Markierungsdatei bestätigen: " + place
		if b := markerBroad(cur.Marker.Path); b != "" {
			what += " (nimmt " + b + " aus der Sicherung)"
		}
		if !s.confirmPassword(w, r, what, cancel) {
			return
		}
		ok, err = "markierung-bestaetigt", s.Store.ConfirmBackupMarker(ctx, actor(r), id, cur.Marker, s.Now())
	case "ablehnen":
		// Eine Bestätigung zurücknehmen geht ohne Passwort.
		ok = "markierung-zurueck"
		if cur.State == store.MarkerPending {
			ok = "markierung-abgelehnt"
			if !s.confirmPassword(w, r, "Markierungsdatei ablehnen: "+place, cancel) {
				return
			}
		}
		err = s.Store.RejectBackupMarker(ctx, actor(r), id, cur.Marker, s.Now())
	case "loeschen":
		if cur.State == store.MarkerPending {
			s.renderError(w, r, http.StatusConflict, "Eine wartende Markierung lässt sich nur bestätigen oder ablehnen.")
			return
		}
		ok, err = "markierung-geloescht", s.Store.RemoveBackupMarker(ctx, actor(r), id, cur.Marker, s.Now())
	default:
		s.renderError(w, r, http.StatusBadRequest, "Unbekannte Aktion.")
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "Diese Markierung gibt es bei diesem PC nicht mehr.")
		return
	case errors.Is(err, store.ErrTooManyMarkers):
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Mehr als %d bestätigte Markierungen je PC gehen nicht, die des Servers zählen mit. Nehmen Sie eine andere zurück, oder legen Sie unter „Einstellen“ einen Ausschluss an, der mehrere Ordner umfasst.", protocol.MaxBackupMarkers))
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok="+ok+"#markierungen", http.StatusSeeOther)
}
