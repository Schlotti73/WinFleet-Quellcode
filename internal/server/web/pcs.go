package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// AgentControl sind die Aktionen, die der Agent-Port ausführt, weil sie
// gehaltene Anfragen des Agents wecken müssen (api.Server).
type AgentControl interface {
	Revoke(ctx context.Context, a store.Actor, agentID, reason string) error
	Enqueue(ctx context.Context, a store.Actor, agentID string, name protocol.Name, params any, lifetime time.Duration) (string, error)
	// PolicyChanged weckt die Agents, damit sie eine geänderte Policy holen.
	PolicyChanged()
}

type overviewData struct {
	fleet
	Full    bool // Übersicht mit Kennzahlen; sonst nur die Liste
	Query   string
	GroupID int64
	Only    bool // nur PCs mit Hinweisen
	Open    bool // nur PCs mit offenen Updates
	Revoked bool // gesperrte PCs mit anzeigen
	Hidden  int  // ausgeblendete gesperrte PCs
	Shown   []pcRow
	Batches []batch     // sichtbare Aktionen (nur Übersicht)
	Update  *updateView // Hinweis auf ein Server-Update (nur Übersicht)
	// Läufe oder Defender-Updates auf mehreren PCs sind unterwegs; so lange
	// sind die Knöpfe für alle PCs gesperrt.
	RunBusy, DefenderBusy bool
}

func (s *Server) getOverview(w http.ResponseWriter, r *http.Request) { s.overview(w, r, true) }
func (s *Server) getPCs(w http.ResponseWriter, r *http.Request)      { s.overview(w, r, false) }

func (s *Server) overview(w http.ResponseWriter, r *http.Request, full bool) {
	f, err := s.loadFleet(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	d := overviewData{fleet: f, Full: full, Query: strings.TrimSpace(q.Get("q")), Only: q.Get("probleme") == "1", Open: q.Get("offen") == "1", Revoked: q.Get("gesperrte") == "1"}
	d.GroupID, _ = strconv.ParseInt(q.Get("gruppe"), 10, 64)
	needle := strings.ToLower(d.Query)
	for _, p := range f.PCs {
		switch {
		case needle != "" && !strings.Contains(strings.ToLower(p.Hostname), needle) && !strings.Contains(p.ID, needle) &&
			!strings.Contains(strings.ToLower(p.Group), needle):
			continue
		case d.GroupID > 0 && p.GroupID != d.GroupID:
			continue
		case d.GroupID < 0 && p.GroupID != 0: // -1: ohne Gruppe
			continue
		case d.Only && len(p.Issues) == 0:
			continue
		case d.Open && p.Updates+p.Windows == 0:
			continue
		case p.Status == store.StatusRevoked && !d.Revoked:
			d.Hidden++
			continue
		}
		d.Shown = append(d.Shown, p)
	}
	if full {
		if d.Batches, err = s.loadBatches(r.Context(), f, batchCommands); err != nil {
			s.fail(w, r, err)
			return
		}
		active := 0
		for _, p := range f.PCs {
			if p.Status == store.StatusActive {
				active++
			}
		}
		d.RunBusy, d.DefenderBusy = fleetBusy(d.Batches, protocol.CmdRunNow, active), fleetBusy(d.Batches, protocol.CmdDefenderUpdate, active)
		if d.Update, err = s.loadUpdate(r.Context()); err != nil {
			s.Log.Warn("Stand des Updates", "err", err)
		}
	}
	title, nav := "Übersicht", "overview"
	if !full {
		title, nav = "PCs", "pcs"
	}
	s.render(w, r, http.StatusOK, "overview.html", page{Title: title, Nav: nav, Message: flash(r), Data: d})
}

// flash liest eine kurze Bestätigung aus der Adresse (nach einer Aktion).
func flash(r *http.Request) string {
	ok := r.URL.Query().Get("ok")
	for _, k := range []string{"pfad-entfernt-regel-", "pfad-entfernt-"} {
		if n, found := strings.CutPrefix(ok, k); found {
			if _, err := strconv.Atoi(n); err != nil {
				return ""
			}
			text := "Pfad aus " + n + " Ständen entfernt; frei wird der Platz beim Aufräumen nach der Karenz."
			if k == "pfad-entfernt-" {
				return text + " Ein Ausschluss für diesen PC verhindert, dass er wiederkommt."
			}
			return text + " Den Ausschluss für diesen PC gab es schon."
		}
	}
	switch ok {
	case "gruppe":
		return "Gruppe zugewiesen."
	case "gesperrt":
		return "PC gesperrt. Sein Zertifikat gilt nicht mehr, offene Aufträge sind abgebrochen."
	case "pc-geloescht":
		return "PC gelöscht. Im Audit-Log bleibt der Eintrag."
	case "angelegt":
		return "Gruppe angelegt."
	case "geloescht":
		return "Gruppe gelöscht."
	case "zurueckgezogen":
		return "Token zurückgezogen."
	case "gestartet":
		return "Lauf gestartet. Der Fortschritt erscheint unten, sobald der PC den Auftrag abholt."
	case "inventar":
		return "Inventar angefordert. Die Tabelle zeigt den neuen Stand von selbst, sobald der PC ihn liefert."
	case "messen":
		return "Messung angefordert. Der PC misst die Ordner der Programme ohne Angabe; das kann einige Minuten dauern, die Tabelle aktualisiert sich von selbst."
	case "programm-entfernen":
		return "Entfernen angefordert. Der PC beginnt, sobald er den Auftrag abholt; das Ergebnis steht oben und unten bei den Aufträgen."
	case "windows-suche":
		return "Suche nach Windows-Updates angefordert. Installiert wird dabei nichts; das Ergebnis erscheint unter „Windows Update“, die Suche kann einige Minuten dauern."
	case "defender":
		return "Defender-Update angefordert. Das Ergebnis erscheint unten, sobald der PC den Auftrag erledigt hat."
	case "gespeichert":
		return "Gespeichert. Die PCs übernehmen die Änderung bei ihrer nächsten Verbindung."
	case "ausnahme":
		return "Regel angelegt. Die PCs übernehmen sie bei ihrer nächsten Verbindung."
	case "geloescht-ausnahme":
		return "Regel gelöscht."
	case "geaendert-ausnahme":
		return "Regel geändert. Die PCs übernehmen die Änderung bei ihrer nächsten Verbindung."
	case "neustart":
		return "Neustart angefordert. Angemeldete Nutzer werden 15 Minuten vorher gewarnt."
	case "freigegeben":
		return "Lauf freigegeben. Bis zum nächsten Stand sichert dieser PC ohne Höchstmenge, nur durch den Platz begrenzt; „Jetzt sichern“ beginnt sofort."
	case "behalten":
		return "Stand wird dauerhaft behalten. Das Aufräumen lässt ihn stehen, bis Sie ihn wieder freigeben."
	case "schon-behalten":
		return "Dieser Stand wird schon dauerhaft behalten."
	case "nicht-behalten":
		return "Stand freigegeben. Für ihn gilt wieder die Aufbewahrung; das nächste Aufräumen kann ihn löschen."
	case "markierung-bestaetigt":
		return "Markierung bestätigt. Der PC übernimmt das bei seiner nächsten Verbindung und lässt den Ordner ab dem nächsten Lauf aus; in älteren Ständen bleibt er."
	case "markierung-abgelehnt":
		return "Markierung abgelehnt. Der Ordner wird weiter gesichert, und die Markierung meldet sich mit gleichem Inhalt nicht erneut."
	case "markierung-zurueck":
		return "Bestätigung zurückgenommen. Der Ordner wird ab dem nächsten Lauf wieder gesichert."
	case "markierung-geloescht":
		return "Eintrag gelöscht. Liegt die Markierungsdatei noch auf dem PC, meldet der nächste Lauf sie neu."
	case "alter-pc":
		return "Zugeordnet. Die Stände des alten PCs stehen unten."
	case "alter-pc-aufgehoben":
		return "Zuordnung aufgehoben. Aus den alten Ständen lässt sich auf diesen PC nichts mehr zurückschreiben."
	case "zurueckschreiben":
		return "Zurückschreiben angefordert. Der PC beginnt, sobald er den Auftrag abholt; das Ergebnis steht unten bei den Aufträgen."
	case "sicherung-abbrechen":
		return "Abbruch angefordert. Der PC hält die Sicherung an, sobald er den Auftrag abholt, spätestens nach 2 Minuten."
	case "sicherung":
		return "Sicherung angefordert. Der PC beginnt, sobald er den Auftrag abholt, auch außerhalb des Sicherungsfensters."
	}
	if code := r.URL.Query().Get("ok"); strings.HasPrefix(code, "gestartet-") || strings.HasPrefix(code, "defender-") {
		return startedText(code)
	}
	return softwareFlash(r.URL.Query().Get("ok"))
}

// back liefert ein sicheres Rücksprungziel innerhalb der Oberfläche.
func back(v, fallback string) string {
	if v == "" || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\\r\n") {
		return fallback
	}
	u, err := url.Parse(v)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return fallback
	}
	return v
}

func withOK(target, ok string) string {
	u, _ := url.Parse(target)
	q := u.Query()
	q.Set("ok", ok)
	u.RawQuery = q.Encode()
	return u.String()
}

// postGroupAssign ordnet die markierten PCs einer Gruppe zu.
func (s *Server) postGroupAssign(w http.ResponseWriter, r *http.Request) {
	ids := r.PostForm["id"]
	if r.PathValue("id") != "" {
		ids = []string{r.PathValue("id")}
	}
	gid, err := strconv.ParseInt(r.PostFormValue("gruppe"), 10, 64)
	if err != nil || gid < 0 {
		s.renderError(w, r, http.StatusBadRequest, "Keine Gruppe gewählt.")
		return
	}
	if len(ids) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein PC markiert.")
		return
	}
	if _, err := s.Store.SetAgentGroup(r.Context(), actor(r), ids, gid, s.Now()); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusBadRequest, "Diese Gruppe gibt es nicht mehr.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, withOK(back(r.PostFormValue("zurueck"), "/pcs"), "gruppe"), http.StatusSeeOther)
}

type pcData struct {
	PC        pcRow
	Groups    []store.Group
	Inventory protocol.Inventory
	Packages  []invRow // Inventar mit wirksamen Ausnahmen
	Jobs      []store.Job
	Windows   []windowsRow // gefundene Windows-Updates (E34)
	Counts    struct{ All, Updates, Excluded, NotUpdatable, Unmanaged int }
	// HideUnmanaged blendet Einträge aus, die nicht aus winget stammen
	// (?verwaltet=1); die Zahlen oben zählen sie weiter mit.
	HideUnmanaged bool
	// CanMeasure: Der Agent kann fehlende Größen messen (E39).
	CanMeasure, Measuring bool
	Live                  liveView
	Runs                  []runListRow
	// Einstellungen und Ausnahmen mit Herkunft (M5).
	Settings      []settingRow
	Exclusions    []policy.ExclusionView
	PolicyCurrent bool   // der Agent hat die aktuelle Policy
	DefenderAuto  string // was der Agent von sich aus mit Defender tut
	PolicyVersion string
	Backup        pcBackup // Bereich Sicherung (B4)
	// Offene Aufträge dieses PCs; ihre Knöpfe sind so lange gesperrt.
	Open struct{ Run, Reboot, Inventory, Search, Defender bool }
}

// invRow ist ein Eintrag im Inventar eines PCs. Excluded heißt: Läufe
// lassen das Paket nach der aufgelösten Policy des PCs aus (dieselbe
// Prüfung wie im Agent).
type invRow struct {
	protocol.InventoryPackage
	Excluded  bool
	Exclusion string // Herkunft und Grund, etwa „global: Treiber vom Hersteller“
	// Nicht verwaltete Programme (E40): Verweis auf die Rückfrage, laufendes
	// Entfernen oder der Grund, warum es nur am PC geht.
	RemoveHref string
	Removing   bool
	OnlyLocal  string
}

// windowsRow ist ein gefundenes Windows-Update auf der PC-Seite.
type windowsRow struct {
	protocol.PendingUpdate
	Excluded  bool
	Exclusion string
	Why       string // Grund, wenn es außerhalb des Umfangs liegt
}

// windowsSkipped erklärt die Gründe des Filters im Agent (internal/agent/wu).
var windowsSkipped = map[string]string{
	"feature_update": "Funktionsupdate, installiert WinFleet nie automatisch",
	"driver":         "Treiber, installiert WinFleet nie automatisch",
	"category":       "weder Sicherheits- noch kritisches Update noch Rollup",
	"user_input":     "verlangt eine Eingabe am PC",
	"optional":       "optionales Update",
}

// windowsRows ordnet die Updates: offene, ausgenommene, dann die außerhalb
// des Umfangs.
func windowsRows(st *protocol.UpdateStatus, pol protocol.Policy, now time.Time) []windowsRow {
	if st == nil {
		return nil
	}
	rank := func(r windowsRow) int {
		switch {
		case r.Skipped != "":
			return 2
		case r.Excluded:
			return 1
		}
		return 0
	}
	var out []windowsRow
	for _, u := range st.Updates {
		row := windowsRow{PendingUpdate: u}
		if u.Skipped != "" {
			row.Why = cmp.Or(windowsSkipped[u.Skipped], u.Skipped)
		} else if ok, e := pol.ExcludedUpdate(u, now); ok {
			row.Excluded, row.Exclusion = true, e.Describe()
		}
		out = append(out, row)
	}
	slices.SortStableFunc(out, func(a, b windowsRow) int { return rank(a) - rank(b) })
	return out
}

func (s *Server) getPC(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	f, err := s.loadFleet(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var d pcData
	found := false
	for _, p := range f.PCs {
		if p.ID == id {
			d.PC, found = p, true
		}
	}
	if !found {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	}
	d.Groups = f.Groups
	d.HideUnmanaged = r.URL.Query().Get("verwaltet") == "1"
	if d.Inventory, err = s.Store.Inventory(ctx, id); err != nil {
		s.fail(w, r, err)
		return
	}
	eff, err := policy.ForAgent(ctx, s.Store, id, s.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Windows = windowsRows(d.PC.Agent.Updates, eff.Policy, s.Now())
	for _, p := range d.Inventory.Packages {
		row := invRow{InventoryPackage: p}
		if p.Source == protocol.SourceWinget {
			if ok, e := eff.Policy.Excluded(protocol.ExclusionPackage, p.ID, s.Now()); ok {
				row.Excluded, row.Exclusion = true, e.Describe()
			}
		}
		if !d.HideUnmanaged || p.Source == protocol.SourceWinget {
			d.Packages = append(d.Packages, row)
		}
		d.Counts.All++
		switch {
		case p.Source != protocol.SourceWinget:
			d.Counts.Unmanaged++
		case p.UpdateAvailable && p.NotUpdatable():
			d.Counts.NotUpdatable++
		case p.UpdateAvailable && row.Excluded:
			d.Counts.Excluded++
		case p.UpdateAvailable:
			d.Counts.Updates++
		}
	}
	if err := s.softwareState(ctx, &d); err != nil {
		s.fail(w, r, err)
		return
	}
	if d.Jobs, err = s.Store.ListJobs(ctx, id, 15); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, o := range []struct {
		cmd protocol.Name
		to  *bool
	}{
		{protocol.CmdRunNow, &d.Open.Run}, {protocol.CmdSystemReboot, &d.Open.Reboot}, {protocol.CmdInventoryScan, &d.Open.Inventory},
		{protocol.CmdWUScan, &d.Open.Search}, {protocol.CmdDefenderUpdate, &d.Open.Defender},
	} {
		if *o.to, err = s.Store.ActiveJob(ctx, id, o.cmd, s.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if d.Live, err = s.buildLive(ctx, id); err != nil {
		s.fail(w, r, err)
		return
	}
	d.Settings, d.Exclusions = effectiveRows(eff), eff.Exclusions
	for _, row := range d.Settings {
		if row.Key == policy.KeyDefender {
			d.DefenderAuto = row.Value
		}
	}
	d.PolicyVersion = eff.Policy.Version
	d.PolicyCurrent = d.PC.PolicyVersion == eff.Policy.Version
	runs, err := s.Store.ListRuns(ctx, id, 5)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, run := range runs {
		row := runListRow{Run: run, Trigger: triggerText(run), Summary: countSummary(run.Counts)}
		row.StatusText, row.Tone = runStatus(run.Status)
		d.Runs = append(d.Runs, row)
	}
	a, err := s.Store.GetAgent(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if d.Backup, err = s.loadPCBackup(ctx, a); err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "pc.html", page{Title: d.PC.Hostname, Nav: "pcs", Message: flash(r), Data: d})
}

// confirmData beschreibt eine Bestätigungsseite für riskante Aktionen.
type confirmData struct {
	Heading string
	Text    string
	Targets []string
	Action  string
	Button  string
	Cancel  string
	Back    string // Beschriftung des Rückwegs, leer: „Abbrechen“
	Reason  bool   // Feld für einen Grund
	Danger  bool
	// Warnings stehen hervorgehoben vor dem Formular. Type ist ein Text, der
	// zur Bestätigung einzugeben ist, TypeLabel benennt ihn.
	Warnings        []string
	Type, TypeLabel string
}

func (s *Server) getRevoke(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if a.Status == store.StatusRevoked {
		s.renderError(w, r, http.StatusConflict, "Dieser PC ist schon gesperrt.")
		return
	}
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "PC sperren", Nav: "pcs", Data: confirmData{
		Heading: "1 PC sperren?",
		Text: "Das Zertifikat des PCs wird sofort ungültig, offene Aufträge werden abgebrochen. Der Agent kann sich danach nicht mehr verbinden. " +
			"Rückgängig machen geht nicht: Für einen neuen Beitritt braucht der PC ein neues Beitritts-Token.",
		Targets: []string{fmt.Sprintf("%s (%s)", a.Hostname, a.ID)},
		Action:  "/pcs/" + a.ID + "/sperren", Button: "Endgültig sperren", Cancel: "/pcs/" + a.ID, Reason: true, Danger: true,
	}})
}

// getDelete fragt nach, bevor ein gesperrter PC gelöscht wird. Aktive PCs
// lassen sich nicht löschen: erst sperren.
func (s *Server) getDelete(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if a.Status != store.StatusRevoked {
		s.renderError(w, r, http.StatusConflict, "Nur gesperrte PCs lassen sich löschen. Erst das Zertifikat sperren.")
		return
	}
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "PC löschen", Nav: "pcs", Data: confirmData{
		Heading: "1 PC löschen?",
		Text: "Der PC verschwindet mit allen Aufträgen, Läufen und Berichten, seinem Inventar, seinen Software-Hinweisen und seinen eigenen Einstellungen und Ausnahmen. " +
			"Rückgängig machen geht nicht. Im Audit-Log bleibt alles stehen; Sicherungen im Repository der Datensicherung bleiben ebenfalls.",
		Targets: []string{fmt.Sprintf("%s (%s)", a.Hostname, a.ID)},
		Action:  "/pcs/" + a.ID + "/loeschen", Button: "Endgültig löschen", Cancel: "/pcs/" + a.ID, Danger: true,
	}})
}

func (s *Server) postDelete(w http.ResponseWriter, r *http.Request) {
	_, err := s.Store.DeleteAgent(r.Context(), actor(r), r.PathValue("id"), s.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	case errors.Is(err, store.ErrNotRevoked):
		s.renderError(w, r, http.StatusConflict, "Nur gesperrte PCs lassen sich löschen. Erst das Zertifikat sperren.")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs?ok=pc-geloescht", http.StatusSeeOther)
}

func (s *Server) postRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reason := clipText(strings.TrimSpace(r.PostFormValue("grund")), 200)
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	if err := s.Agents.Revoke(r.Context(), actor(r), id, reason); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/pcs/"+id+"?ok=gesperrt", http.StatusSeeOther)
}
