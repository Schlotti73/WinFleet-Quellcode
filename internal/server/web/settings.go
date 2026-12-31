package web

import (
	"context"
	"encoding/json"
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

// Einstellungen (Zeitplan, Verschieben, Neustart) und Ausnahmen je Bereich:
// global, Gruppe, PC. Die spezifischere Einstellung gewinnt; die Oberfläche
// zeigt bei jedem Wert, woher er stammt (Skill winfleet-server).

var dayNames = []string{"So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"}

// Anzeigereihenfolge Montag bis Sonntag.
var dayOrder = []int{1, 2, 3, 4, 5, 6, 0}

var rebootLabels = map[string]string{
	protocol.RebootWhenNoUser: "nur wenn niemand angemeldet ist (sonst ausstehend)",
	protocol.RebootAlwaysWarn: "immer, angemeldete Nutzer mit 15 Minuten Vorwarnung",
	protocol.RebootNever:      "nie automatisch (nur per Klick)",
}

var partLabels = map[protocol.Part]string{protocol.PartWinget: "Programme", protocol.PartWU: "Windows Update", protocol.PartReboot: "Neustart"}

var windowDurations = []int{30, 60, 90, 120, 180, 240, 360, 480, 720, 1440}

// defenderChoices sind die angebotenen Abstände für Defender-Updates; 0 ist
// der Standard nach E20.
var defenderChoices = []int{0, 1, 2, 3, 4, 6, 8, 12, 24}

// trayLabels sind die Werte für das Symbol im Infobereich (E41).
var trayLabels = map[string]string{
	protocol.TrayOff:     "aus",
	protocol.TrayBasic:   "Alltagssicht",
	protocol.TrayDetails: "mit technischen Einzelheiten",
}

// defenderText beschreibt den Abstand der Defender-Updates.
func defenderText(hours int) string {
	switch hours {
	case 0:
		return "aktualisieren, wenn älter als 24 Stunden"
	case 1:
		return "jede Stunde aktualisieren"
	}
	return fmt.Sprintf("alle %d Stunden aktualisieren", hours)
}

func windowText(w protocol.Window) string {
	var days []string
	for _, d := range dayOrder {
		for _, x := range w.Days {
			if x == d {
				days = append(days, dayNames[d])
			}
		}
	}
	h, m := w.StartClock()
	end := (h*60 + m + w.Minutes) % (24 * 60)
	return fmt.Sprintf("%s %s–%02d:%02d", strings.Join(days, ", "), w.Start, end/60, end%60)
}

func windowsText(ws []protocol.Window) string {
	if len(ws) == 0 {
		return "kein Wartungsfenster (nur „Jetzt ausführen“)"
	}
	var parts []string
	for _, w := range ws {
		parts = append(parts, windowText(w))
	}
	return strings.Join(parts, "; ")
}

func partsText(ps []protocol.Part) string {
	var out []string
	for _, p := range ps {
		out = append(out, partLabels[p])
	}
	return strings.Join(out, ", ")
}

// settingRow ist ein Wert mit Herkunft für die Anzeige.
type settingRow struct {
	Key, Label, Value, Origin string
}

func effectiveRows(e policy.Effective) []settingRow {
	p := e.Policy
	deferText := "nein"
	if p.DeferWhenUser {
		deferText = fmt.Sprintf("ja, höchstens %d-mal", p.MaxDeferrals)
	}
	rows := []settingRow{
		{policy.KeyWindows, "Wartungsfenster", windowsText(p.Windows), ""},
		{policy.KeyParts, "Teile geplanter Läufe", partsText(p.Parts), ""},
		{policy.KeyCatchUp, "Nachholen nach dem Start", fmt.Sprintf("nach %d Minuten", p.CatchUpMinutes), ""},
		{policy.KeyDefer, "Verschieben bei angemeldetem Nutzer", deferText, ""},
		{policy.KeyReboot, "Neustart", rebootLabels[p.Reboot], ""},
		{policy.KeyDefender, "Defender-Definitionen", defenderText(p.DefenderHours), ""},
		{policy.KeyTray, "Symbol im Infobereich", trayLabels[p.Tray], ""},
	}
	for i := range rows {
		rows[i].Origin = e.Origins[rows[i].Key].Label()
	}
	// Zurückgehalten, weil der Agent das Feld noch nicht kennt: Er arbeitet
	// mit dem Standard, die Herkunft bleibt sichtbar.
	if v, ok := e.Withheld[policy.KeyDefender]; ok {
		rows[5].Value += fmt.Sprintf(" (eingestellter Abstand wirkt erst ab Agent %s)", v)
	}
	if v, ok := e.Withheld[policy.KeyTray]; ok {
		rows[6].Value += fmt.Sprintf(" (eingestelltes Symbol erscheint erst ab Agent %s)", v)
	}
	// Verschieben hängt an zwei Schlüsseln; der spezifischere zählt.
	if o := e.Origins[policy.KeyMaxDeferrals]; scopeRank(o.Scope) > scopeRank(e.Origins[policy.KeyDefer].Scope) {
		rows[3].Origin = o.Label()
	}
	return rows
}

func scopeRank(s string) int {
	return map[string]int{store.ScopeGlobal: 1, store.ScopeGroup: 2, store.ScopePC: 3}[s]
}

// scopeInfo beschreibt einen Bereich.
type scopeInfo struct {
	Scope, ID, Label, Path string
	Agent                  store.Agent
	GroupID                int64
	GroupName              string
}

func (s *Server) scopeFrom(r *http.Request) (scopeInfo, error) {
	ctx := r.Context()
	switch r.PathValue("scope") {
	case "global":
		return globalScope(), nil
	case "gruppe":
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		groups, err := s.Store.ListGroups(ctx)
		if err != nil {
			return scopeInfo{}, err
		}
		for _, g := range groups {
			if g.ID == id {
				return groupScope(g), nil
			}
		}
	case "pc":
		a, err := s.Store.GetAgent(ctx, r.PathValue("id"))
		if errors.Is(err, store.ErrNotFound) {
			break
		}
		if err != nil {
			return scopeInfo{}, err
		}
		return pcScope(a), nil
	}
	return scopeInfo{}, store.ErrNotFound
}

// inherited sind die Einstellungen, die der Bereich erbt: die der
// allgemeineren Bereiche, ohne seine eigenen.
func inherited(sc scopeInfo, all []store.Setting) []store.Setting {
	var keep []store.Setting
	for _, st := range all {
		switch sc.Scope {
		case store.ScopeGlobal:
			continue
		case store.ScopeGroup:
			if st.Scope != store.ScopeGlobal {
				continue
			}
		case store.ScopePC:
			if st.Scope == store.ScopePC {
				continue
			}
		}
		keep = append(keep, st)
	}
	return keep
}

// target ist das Ziel, für das der Bereich aufgelöst wird.
func (sc scopeInfo) target(d policy.Data) policy.Target {
	return policy.Target{AgentID: sc.Agent.ID, GroupID: sc.GroupID, GroupName: d.Groups[sc.GroupID]}
}

type windowRow struct {
	Index   int
	Days    map[int]bool
	Start   string
	Minutes int
	// Geerbt sind dieselben Angaben, wie sie ohne eigenen Wert gälten; das
	// Häkchen „erben“ stellt sie wieder her (static/settings.js).
	Geerbt *windowRow
}

// windowsArgs sind die Fenster für die Teilvorlage "fenster".
type windowsArgs struct {
	Key       string
	Windows   []windowRow
	DayOrder  []int
	DayNames  []string
	Durations []int
}

type settingsForm struct {
	Scope   scopeInfo
	Fields  map[string]fieldView // je Schlüssel, siehe settingFields
	Geerbt  settingsValues       // was ohne eigene Werte gälte
	Choices []int
	// MinDefenderAgent ist die erste Agent-Version, die den Abstand kennt.
	MinDefenderAgent string
	Trays            []settingRow
	MinTrayAgent     string
	DayOrder         []int
	DayNames         []string
	Durations        []int
	Reboots          []settingRow
	settingsValues
}

// settingsValues sind die Werte in den Feldern des Formulars.
type settingsValues struct {
	Windows  []windowRow
	Parts    map[string]bool
	CatchUp  string
	Defer    bool
	MaxDefer string
	Reboot   string
	Defender int // Stunden, 0 = Standard
	Tray     string
}

const formWindows = 4

// settingFields sind die Felder des Formulars in der Reihenfolge der Seite.
var settingFields = []settingField{
	{policy.KeyWindows, []string{policy.KeyWindows}, "Wartungsfenster", func(f url.Values) (map[string]json.RawMessage, error) {
		ws, err := parseWindows(f, "Wartungsfenster")
		if err != nil {
			return nil, err
		}
		return checked(policy.KeyWindows, ws, nil)
	}},
	{policy.KeyParts, []string{policy.KeyParts}, "Teile geplanter Läufe", func(f url.Values) (map[string]json.RawMessage, error) {
		var parts []protocol.Part
		for _, p := range []protocol.Part{protocol.PartWinget, protocol.PartWU, protocol.PartReboot} {
			if f.Get("teil_"+string(p)) == "1" {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 {
			return nil, errors.New("Mindestens ein Teil für geplante Läufe wählen oder „erben“ ankreuzen.")
		}
		return checked(policy.KeyParts, parts, nil)
	}},
	{policy.KeyDefer, []string{policy.KeyDefer, policy.KeyMaxDeferrals}, "Verschieben", func(f url.Values) (map[string]json.RawMessage, error) {
		on, present := lastValue(f, "verschieben")
		if !present && !f.Has("verschieben_max") {
			return nil, nil
		}
		n, err := strconv.Atoi(f.Get("verschieben_max"))
		if err != nil {
			return nil, errors.New("Verschieben: Anzahl als Zahl angeben")
		}
		v, err := checked(policy.KeyMaxDeferrals, n, errors.New("Verschieben: 0 bis 10"))
		if err != nil {
			return nil, err
		}
		v[policy.KeyDefer] = rawValue(on)
		return v, nil
	}},
	{policy.KeyCatchUp, []string{policy.KeyCatchUp}, "Nachholen", func(f url.Values) (map[string]json.RawMessage, error) {
		n, err := strconv.Atoi(f.Get("nachholen"))
		if err != nil {
			return nil, errors.New("Nachholen: Minuten als Zahl angeben")
		}
		return checked(policy.KeyCatchUp, n, errors.New("Nachholen: 0 bis 240 Minuten"))
	}},
	{policy.KeyReboot, []string{policy.KeyReboot}, "Neustart", func(f url.Values) (map[string]json.RawMessage, error) {
		return checked(policy.KeyReboot, f.Get("neustart"), errors.New("Neustart-Regel unbekannt"))
	}},
	// Ein Formular ohne eines der beiden folgenden Felder (vor ihnen
	// geladen) ändert sie nicht.
	{policy.KeyDefender, []string{policy.KeyDefender}, "Defender-Definitionen", func(f url.Values) (map[string]json.RawMessage, error) {
		if !f.Has("defender") {
			return nil, nil
		}
		n, err := strconv.Atoi(f.Get("defender"))
		if err != nil {
			return nil, errors.New("Defender: Abstand in Stunden angeben")
		}
		return checked(policy.KeyDefender, n, fmt.Errorf("Defender: 0 bis %d Stunden", protocol.MaxDefenderHours))
	}},
	{policy.KeyTray, []string{policy.KeyTray}, "Symbol im Infobereich", func(f url.Values) (map[string]json.RawMessage, error) {
		if !f.Has("symbol") {
			return nil, nil
		}
		return checked(policy.KeyTray, f.Get("symbol"), errors.New("Symbol im Infobereich: Auswahl unbekannt"))
	}},
}

// checked prüft einen Wert vor dem Speichern; msg ersetzt die Meldung.
func checked(key string, v any, msg error) (map[string]json.RawMessage, error) {
	b := rawValue(v)
	if err := policy.ValidateValue(key, b); err != nil {
		if msg != nil {
			return nil, msg
		}
		return nil, err
	}
	return map[string]json.RawMessage{key: b}, nil
}

// policyValues sind die Werte einer Policy je Schlüssel.
func policyValues(p protocol.Policy) map[string]json.RawMessage {
	ws := p.Windows
	if ws == nil {
		ws = []protocol.Window{}
	}
	return map[string]json.RawMessage{policy.KeyWindows: rawValue(ws), policy.KeyParts: rawValue(p.Parts), policy.KeyCatchUp: rawValue(p.CatchUpMinutes),
		policy.KeyDefer: rawValue(p.DeferWhenUser), policy.KeyMaxDeferrals: rawValue(p.MaxDeferrals), policy.KeyReboot: rawValue(p.Reboot),
		policy.KeyDefender: rawValue(p.DefenderHours), policy.KeyTray: rawValue(p.Tray)}
}

func newSettingsValues(p protocol.Policy) settingsValues {
	v := settingsValues{Windows: windowRows(p.Windows), Parts: map[string]bool{}, CatchUp: strconv.Itoa(p.CatchUpMinutes), Defer: p.DeferWhenUser,
		MaxDefer: strconv.Itoa(p.MaxDeferrals), Reboot: p.Reboot, Defender: p.DefenderHours, Tray: p.Tray}
	for _, x := range p.Parts {
		v.Parts[string(x)] = true
	}
	return v
}

// ownKeys sind die im Bereich selbst gesetzten Schlüssel mit gültigem Wert.
func ownKeys(sc scopeInfo, d policy.Data, valid func(string, json.RawMessage) error) map[string]bool {
	own := map[string]bool{}
	for _, st := range d.Settings {
		if st.Scope == sc.Scope && st.ScopeID == sc.ID && valid(st.Key, st.Value) == nil {
			own[st.Key] = true
		}
	}
	return own
}

// buildSettingsForm füllt das Formular mit den gespeicherten Werten, eigenen
// oder geerbten. Mit posted (nach einem Fehler) stehen stattdessen die
// Eingaben darin.
func (s *Server) buildSettingsForm(ctx context.Context, sc scopeInfo, d policy.Data, posted url.Values) (settingsForm, error) {
	resolve := func(all []store.Setting, x scopeInfo) policy.Effective {
		return policy.Resolve(x.target(d), all, nil, s.Now())
	}
	parent, now := resolve(inherited(sc, d.Settings), sc), resolve(upTo(sc, d.Settings), sc)
	f := settingsForm{Scope: sc, settingsValues: newSettingsValues(now.Policy), Geerbt: newSettingsValues(parent.Policy), DayOrder: dayOrder, DayNames: dayNames,
		MinDefenderAgent: protocol.MinAgentDefenderHours, MinTrayAgent: protocol.MinAgentTray}
	for _, r := range []string{protocol.RebootWhenNoUser, protocol.RebootAlwaysWarn, protocol.RebootNever} {
		f.Reboots = append(f.Reboots, settingRow{Key: r, Label: rebootLabels[r]})
	}
	for _, t := range []string{protocol.TrayOff, protocol.TrayBasic, protocol.TrayDetails} {
		f.Trays = append(f.Trays, settingRow{Key: t, Label: trayLabels[t]})
	}
	below, err := s.below(ctx, sc, d)
	if err != nil {
		return f, err
	}
	dev := deviationsFor(below, d, settingFields, "", func(x scopeInfo) map[string]settingRow {
		return rowMap(effectiveRows(resolve(upTo(x, d.Settings), x)))
	})
	f.Fields = fieldViews(sc, settingFields, ownKeys(sc, d, policy.ValidateValue), policyValues(now.Policy), policyValues(parent.Policy), rowMap(effectiveRows(parent)), dev)
	if posted != nil {
		postedOwn(f.Fields, posted)
		f.Windows = postedWindows(posted, f.Windows)
		for _, p := range []protocol.Part{protocol.PartWinget, protocol.PartWU, protocol.PartReboot} {
			f.Parts[string(p)] = posted.Get("teil_"+string(p)) == "1"
		}
		f.CatchUp, f.MaxDefer = postedText(posted, "nachholen", f.CatchUp), postedText(posted, "verschieben_max", f.MaxDefer)
		f.Defer = postedFlag(posted, "verschieben", f.Defer)
		f.Reboot, f.Tray = postedText(posted, "neustart", f.Reboot), postedText(posted, "symbol", f.Tray)
		if n, err := strconv.Atoi(posted.Get("defender")); err == nil && n >= 0 && n <= protocol.MaxDefenderHours {
			f.Defender = n
		}
	}
	f.Windows, f.Durations = pairWindows(f.Windows, f.Geerbt.Windows)
	f.Choices = withChoice(defenderChoices, f.Defender, f.Geerbt.Defender)
	return f, nil
}

func rowMap(rows []settingRow) map[string]settingRow {
	out := map[string]settingRow{}
	for _, r := range rows {
		out[r.Key] = r
	}
	return out
}

func (s *Server) getSettingsEdit(w http.ResponseWriter, r *http.Request) {
	sc, d, ok := s.settingsScope(w, r)
	if !ok {
		return
	}
	s.renderSettingsEdit(w, r, sc, d, nil, "")
}

// renderSettingsEdit zeigt das Formular; mit errText als Antwort auf eine
// Eingabe, die nicht gespeichert wurde.
func (s *Server) renderSettingsEdit(w http.ResponseWriter, r *http.Request, sc scopeInfo, d policy.Data, posted url.Values, errText string) {
	f, err := s.buildSettingsForm(r.Context(), sc, d, posted)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := page{Title: "Einstellungen " + sc.Label, Nav: "settings", Message: flash(r), Error: errText, Data: f}
	p.MessageLink = sc.savedLink(p.Message)
	status := http.StatusOK
	if errText != "" {
		status = http.StatusUnprocessableEntity
	}
	s.render(w, r, status, "settings_edit.html", p)
}

// parseWindows liest die Fenster w0, w1 … des Formulars. Ein Fenster
// ohne Wochentag zählt nicht.
func parseWindows(f url.Values, what string) ([]protocol.Window, error) {
	ws := []protocol.Window{}
	for i := range protocol.MaxWindows {
		var days []int
		for _, v := range f[fmt.Sprintf("w%d_tag", i)] {
			d, err := strconv.Atoi(v)
			if err != nil || d < 0 || d > 6 {
				return nil, errors.New("Wochentag ungültig")
			}
			days = append(days, d)
		}
		if len(days) == 0 {
			continue
		}
		min, _ := strconv.Atoi(f.Get(fmt.Sprintf("w%d_dauer", i)))
		w := protocol.Window{Days: days, Start: f.Get(fmt.Sprintf("w%d_beginn", i)), Minutes: min}
		if err := w.Validate(); err != nil {
			return nil, fmt.Errorf("%s %d: %w", what, i+1, err)
		}
		ws = append(ws, w)
	}
	return ws, nil
}

// windowRows füllt die Zeilen des Formulars mit den Fenstern ws, mindestens
// vier.
func windowRows(ws []protocol.Window) []windowRow {
	var out []windowRow
	for i := range max(formWindows, len(ws)) {
		row := emptyWindow(i)
		if i < len(ws) {
			w := ws[i]
			for _, d := range w.Days {
				row.Days[d] = true
			}
			row.Start, row.Minutes = w.Start, w.Minutes
		}
		out = append(out, row)
	}
	return out
}

func emptyWindow(i int) windowRow {
	return windowRow{Index: i, Days: map[int]bool{}, Start: "19:00", Minutes: 240}
}

// pairWindows stellt jeder Zeile ihre geerbte gegenüber und liefert die
// angebotenen Dauern.
func pairWindows(rows, parent []windowRow) ([]windowRow, []int) {
	durations := windowDurations
	for len(rows) < len(parent) {
		rows = append(rows, emptyWindow(len(rows)))
	}
	for i := range rows {
		g := emptyWindow(i)
		if i < len(parent) {
			g = parent[i]
		}
		rows[i].Geerbt = &g
		durations = withChoice(durations, rows[i].Minutes, g.Minutes)
	}
	return rows, durations
}

func (s *Server) postSettingsEdit(w http.ResponseWriter, r *http.Request) {
	sc, d, ok := s.settingsScope(w, r)
	if !ok {
		return
	}
	values, perr := parseFields(r.PostForm, settingFields, sc.inheritWord())
	if perr != nil {
		s.renderSettingsEdit(w, r, sc, d, r.PostForm, perr.Error())
		return
	}
	n, err := s.Store.SetSettings(r.Context(), actor(r), sc.Scope, sc.ID, values, s.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if n > 0 && s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	http.Redirect(w, r, sc.Path+"?ok=gespeichert", http.StatusSeeOther)
}

// Übersicht der Einstellungen

type scopeSummary struct {
	Label, Path string
	Members     int
	Cells       []string // je Spalte: eigener Wert oder ""; nil: erbt alles
}

// scopeList stellt die Bereiche mit ihren eigenen Werten zusammen: global,
// alle Gruppen und die PCs, die etwas Eigenes haben. cells beschreibt die
// eigenen Einstellungen eines Bereichs; keine heißt nil, außer global.
func (s *Server) scopeList(ctx context.Context, suffix string, isKey func(string) bool, cells func(sc scopeInfo, d policy.Data, own []store.Setting) []string) ([]scopeSummary, error) {
	d, err := policy.Load(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	groups, err := s.Store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	own := map[[2]string][]store.Setting{}
	for _, st := range d.Settings {
		if isKey(st.Key) {
			k := [2]string{st.Scope, st.ScopeID}
			own[k] = append(own[k], st)
		}
	}
	row := func(sc scopeInfo, members int) scopeSummary {
		x := scopeSummary{Label: sc.Label, Path: sc.Path + suffix, Members: members}
		if o := own[[2]string{sc.Scope, sc.ID}]; len(o) > 0 || sc.Scope == store.ScopeGlobal {
			x.Cells = cells(sc, d, o)
		}
		return x
	}
	list := []scopeSummary{row(globalScope(), len(agents))}
	for _, g := range groups {
		list = append(list, row(groupScope(g), g.Members))
	}
	for _, a := range agents {
		if x := row(pcScope(a), 1); x.Cells != nil {
			list = append(list, x)
		}
	}
	return list, nil
}

// getSettings zeigt die Zeitpläne je Bereich.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	cols := []string{policy.KeyWindows, policy.KeyParts, policy.KeyDefer, policy.KeyReboot, policy.KeyDefender, policy.KeyTray}
	isKey := func(k string) bool { return slices.Contains(policy.Keys, k) }
	list, err := s.scopeList(r.Context(), "", isKey, func(sc scopeInfo, d policy.Data, own []store.Setting) []string {
		set := map[string]bool{}
		for _, st := range own {
			set[st.Key] = true
		}
		set[policy.KeyDefer] = set[policy.KeyDefer] || set[policy.KeyMaxDeferrals]
		// Auflösen nur mit den eigenen Werten; nicht gesetzte bleiben leer.
		rows := rowMap(effectiveRows(policy.Resolve(sc.target(d), relabel(own), nil, s.Now())))
		out := make([]string, len(cols))
		for i, k := range cols {
			if set[k] {
				out[i] = rows[k].Value
			}
		}
		return out
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "settings.html", page{Title: "Zeitpläne", Nav: "settings", Data: list})
}

// getBackupDefaults zeigt die Vorgaben der Sicherung je Bereich.
func (s *Server) getBackupDefaults(w http.ResponseWriter, r *http.Request) {
	list, err := s.scopeList(r.Context(), "/sicherung", policy.IsBackupKey, func(sc scopeInfo, d policy.Data, own []store.Setting) []string {
		return backupCells(sc, backupRows(backupScope(sc, d, relabel(own))), own)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "settings_backup_list.html", page{Title: "Sicherungsvorgaben", Nav: "settings-backup", Data: list})
}

// backupCells sind die Spalten der Sicherungsvorgaben: Sicherung, Fenster,
// Ausschlüsse, Aufbewahrung, überfällig und was sonst noch gesetzt ist.
// Nicht gesetzte Werte bleiben leer; global nennt den Standard.
func backupCells(sc scopeInfo, rows map[string]settingRow, own []store.Setting) []string {
	set := map[string]bool{}
	rules := 0
	for _, st := range own {
		if policy.ValidateBackupValue(st.Key, st.Value) != nil {
			continue
		}
		set[st.Key] = true
		if st.Key == policy.KeyBackupRules {
			var list []string
			json.Unmarshal(st.Value, &list)
			rules = len(list)
		}
	}
	value := func(keys ...string) string {
		var out []string
		own := false
		for _, k := range keys {
			own = own || set[k]
			if set[k] || sc.Scope == store.ScopeGlobal {
				out = append(out, rows[k].Value)
			}
		}
		if !own && len(out) > 0 {
			return strings.Join(out, ", ") + " (Standard)"
		}
		return strings.Join(out, ", ")
	}
	ruleText := ""
	if rules > 0 {
		ruleText = plural(rules, "Regel", "Regeln")
	}
	var more []string
	for _, x := range []struct{ key, name string }{
		{policy.KeyBackupCatchUp, "Nachholen"}, {policy.KeyBackupSystemDirs, "Windows und Programme"}, {policy.KeyBackupHyperV, "Hyper-V-VMs"},
		{policy.KeyBackupMetered, "getaktete Verbindungen"}, {policy.KeyBackupBandwidth, "Upload"}, {policy.KeyBackupFullRead, "alles neu lesen"},
		{policy.KeyBackupDefender, "Defender-Ausnahme"},
	} {
		if set[x.key] {
			more = append(more, x.name+": "+rows[x.key].Value)
		}
	}
	return []string{value(policy.KeyBackupEnabled), value(policy.KeyBackupWindows), ruleText,
		value(policy.KeyBackupKeepDays, policy.KeyBackupKeepMonths), value(policy.KeyBackupOverdue), strings.Join(more, "; ")}
}

// webSettings sind die Daten der Seite Webinterface.
type webSettings struct {
	ActionKeep        int
	ActionKeepChoices []keepChoice
}

type keepChoice struct {
	Minutes int
	Label   string
}

func (s *Server) getWebSettings(w http.ResponseWriter, r *http.Request) {
	keep, err := s.actionKeepMinutes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var choices []keepChoice
	for _, n := range actionKeepChoices {
		choices = append(choices, keepChoice{Minutes: n, Label: actionKeepLabel(n)})
	}
	msg := ""
	if r.URL.Query().Get("ok") == "gespeichert" {
		msg = "Gespeichert. Die Übersicht nutzt die neue Dauer ab sofort."
	}
	s.render(w, r, http.StatusOK, "settings_web.html", page{Title: "Webinterface", Nav: "webui", Message: msg,
		Data: webSettings{ActionKeep: keep, ActionKeepChoices: choices}})
}

// relabel macht eigene Einstellungen eines Bereichs global, damit Resolve
// sie ohne passenden PC auflöst.
func relabel(in []store.Setting) []store.Setting {
	out := make([]store.Setting, len(in))
	for i, st := range in {
		st.Scope, st.ScopeID = store.ScopeGlobal, ""
		out[i] = st
	}
	return out
}

func atoi64(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

// Ausnahmen

type exclusionRow struct {
	store.ExclusionRule
	ScopeLabel string
	Expired    bool
}

type exclusionInput struct {
	Kind, Target, Action, Scope, Reason, Until string
}

func (s *Server) loadExclusions(r *http.Request, in exclusionInput) (exclusionsData, error) {
	ctx := r.Context()
	d := exclusionsData{Form: in}
	rules, err := s.Store.ExclusionRules(ctx)
	if err != nil {
		return d, err
	}
	if d.Groups, err = s.Store.ListGroups(ctx); err != nil {
		return d, err
	}
	if d.Agents, err = s.Store.ListAgents(ctx); err != nil {
		return d, err
	}
	// Auswahl fürs Ziel: die winget-Pakete aus dem Inventar aktiver PCs.
	if d.Packages, err = s.Store.PackageSummaries(ctx, "", maxTargetChoices); err != nil {
		return d, err
	}
	groupName := map[string]string{}
	for _, g := range d.Groups {
		groupName[strconv.FormatInt(g.ID, 10)] = g.Name
	}
	host := map[string]string{}
	for _, a := range d.Agents {
		host[a.ID] = a.Hostname
	}
	if in.Kind == protocol.ExclusionUpdate {
		d.Title = updateTitle(d.Agents, in.Target)
	}
	now := s.Now()
	for _, rule := range rules {
		row := exclusionRow{ExclusionRule: rule, Expired: !rule.Until.IsZero() && !now.Before(rule.Until)}
		switch rule.Scope {
		case store.ScopeGlobal:
			row.ScopeLabel = "global"
		case store.ScopeGroup:
			row.ScopeLabel = "Gruppe " + groupName[rule.ScopeID]
		case store.ScopePC:
			row.ScopeLabel = "PC " + host[rule.ScopeID]
		}
		d.Rules = append(d.Rules, row)
	}
	return d, nil
}

func (s *Server) getExclusions(w http.ResponseWriter, r *http.Request) {
	// ?bereich=pc:<id> wählt den Bereich vor (Knopf auf der PC-Seite). Ein
	// unbekannter Wert wählt im Formular nichts aus und landet nie in einer
	// Regel, denn gespeichert wird nur, was das Formular schickt.
	scope := r.URL.Query().Get("bereich")
	if scope == "" || len(scope) > 100 {
		scope = "global"
	}
	// „Ausnehmen“ an einer Zeile der Windows-Updates füllt Art und Ziel aus;
	// geprüft wird wie jede Eingabe erst beim Anlegen.
	in := exclusionInput{Kind: protocol.ExclusionPackage, Action: "exclude", Scope: scope}
	if kind, target := r.URL.Query().Get("art"), r.URL.Query().Get("ziel"); exclusionKinds[kind] != "" && len(target) <= 130 {
		in.Kind, in.Target = kind, target
	}
	d, err := s.loadExclusions(r, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "exclusions.html", page{Title: "Ausnahmen", Nav: "exclusions", Message: flash(r), Data: d})
}

// exclusionKinds benennt die Arten von Ausnahmen.
var exclusionKinds = map[string]string{protocol.ExclusionPackage: "Paket", protocol.ExclusionKB: "Update", protocol.ExclusionUpdate: "Update"}

// updateTitle liefert den Titel zu einer UpdateID, wie ihn ein PC gemeldet
// hat; leer, wenn gerade keinem PC dieses Update angeboten wird.
func updateTitle(agents []store.Agent, id string) string {
	for _, a := range agents {
		if a.Updates == nil {
			continue
		}
		for _, u := range a.Updates.Updates {
			if u.UpdateID == id {
				return u.Describe()
			}
		}
	}
	return ""
}

type exclusionsData struct {
	Rules    []exclusionRow
	Groups   []store.Group
	Agents   []store.Agent
	Packages []store.PackageSummary // Vorschläge fürs Ziel
	Form     exclusionInput
	Edit     exclusionRow // nur beim Bearbeiten
	Title    string       // Titel des vorgewählten Updates
}

// maxTargetChoices begrenzt die Vorschläge fürs Ziel einer Ausnahme.
const maxTargetChoices = 5000

func readExclusionInput(r *http.Request) exclusionInput {
	f := r.PostForm
	return exclusionInput{Kind: f.Get("art"), Target: strings.TrimSpace(f.Get("ziel")), Action: f.Get("wirkung"), Scope: f.Get("bereich"),
		Reason: strings.TrimSpace(f.Get("grund")), Until: f.Get("bis")}
}

// formDate zeigt das gespeicherte Ende (Mitternacht danach) als letzten
// Gültigkeitstag im Datumsfeld.
func formDate(until time.Time) string {
	if until.IsZero() {
		return ""
	}
	return until.Local().Add(-time.Second).Format("2006-01-02")
}

// parseExclusion prüft die Eingabe und liefert die Regel oder eine Meldung
// für das Formular. keep ist das bisherige Ende beim Bearbeiten: Ein
// unverändertes Datum darf in der Vergangenheit liegen, damit sich eine
// abgelaufene Regel etwa im Grund korrigieren lässt.
func (s *Server) parseExclusion(in exclusionInput, keep time.Time) (store.ExclusionRule, string) {
	rule := store.ExclusionRule{Kind: in.Kind, Target: in.Target, Action: in.Action, Reason: in.Reason}
	if rule.Kind == protocol.ExclusionKB {
		rule.Target = strings.ToUpper(rule.Target)
		if !strings.HasPrefix(rule.Target, "KB") {
			rule.Target = "KB" + rule.Target
		}
	}
	if rule.Kind == protocol.ExclusionUpdate {
		rule.Target = strings.ToLower(rule.Target)
	}
	scope, id, _ := strings.Cut(in.Scope, ":")
	rule.Scope, rule.ScopeID = scope, id
	switch {
	case in.Until == "":
	case !keep.IsZero() && in.Until == formDate(keep):
		rule.Until = keep
	default:
		t, err := time.ParseInLocation("2006-01-02", in.Until, time.Local)
		if err != nil {
			return rule, "Datum ungültig."
		}
		rule.Until = t.AddDate(0, 0, 1) // gilt bis einschließlich dieses Tages
		if !rule.Until.After(s.Now()) {
			return rule, "Das Ablaufdatum liegt in der Vergangenheit."
		}
	}
	src := map[string]string{store.ScopeGlobal: protocol.SourceGlobal, store.ScopeGroup: protocol.SourceGroup, store.ScopePC: protocol.SourcePC}[scope]
	if err := protocol.ValidateExclusion(protocol.Exclusion{Kind: rule.Kind, Target: rule.Target, Reason: rule.Reason, Source: src}); err != nil {
		return rule, "Ungültige Ausnahme: " + err.Error()
	}
	if rule.Action != "exclude" && rule.Action != "allow" {
		return rule, "Wirkung unbekannt."
	}
	return rule, ""
}

// exclusionStoreError übersetzt Fehler aus Add- und UpdateExclusion in eine Meldung;
// "" heißt: kein Eingabefehler.
func exclusionStoreError(err error) string {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "Diesen Bereich gibt es nicht mehr."
	case strings.Contains(err.Error(), "Bereich"):
		return "Bereich wählen."
	}
	return ""
}

func (s *Server) postExclusion(w http.ResponseWriter, r *http.Request) {
	in := readExclusionInput(r)
	fail := func(msg string) {
		d, err := s.loadExclusions(r, in)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, r, http.StatusUnprocessableEntity, "exclusions.html", page{Title: "Ausnahmen", Nav: "exclusions", Refresh: "/ausnahmen", Error: msg, Data: d})
	}
	rule, msg := s.parseExclusion(in, time.Time{})
	if msg != "" {
		fail(msg)
		return
	}
	if err := s.labelRule(r, &rule, store.ExclusionRule{}); err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := s.Store.AddExclusion(r.Context(), actor(r), rule, s.Now()); err != nil {
		if msg := exclusionStoreError(err); msg != "" {
			fail(msg)
			return
		}
		s.fail(w, r, err)
		return
	}
	if s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	http.Redirect(w, r, "/ausnahmen?ok=ausnahme", http.StatusSeeOther)
}

// labelRule merkt sich den Titel zur UpdateID, denn später bietet ihn
// vielleicht kein PC mehr an. old ist die Regel vor dem Bearbeiten.
func (s *Server) labelRule(r *http.Request, rule *store.ExclusionRule, old store.ExclusionRule) error {
	if rule.Kind != protocol.ExclusionUpdate {
		return nil
	}
	agents, err := s.Store.ListAgents(r.Context())
	if err != nil {
		return err
	}
	rule.Label = updateTitle(agents, rule.Target)
	if rule.Label == "" && old.Kind == rule.Kind && old.Target == rule.Target {
		rule.Label = old.Label
	}
	return nil
}

func ruleInput(x store.ExclusionRule) exclusionInput {
	scope := x.Scope
	if x.ScopeID != "" {
		scope += ":" + x.ScopeID
	}
	return exclusionInput{Kind: x.Kind, Target: x.Target, Action: x.Action, Scope: scope, Reason: x.Reason, Until: formDate(x.Until)}
}

func (s *Server) renderExclusionEdit(w http.ResponseWriter, r *http.Request, status int, x exclusionRow, in exclusionInput, msg string) {
	d, err := s.loadExclusions(r, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Rules, d.Edit = nil, x
	s.render(w, r, status, "exclusion_edit.html", page{Title: "Regel bearbeiten", Nav: "exclusions", Error: msg, Data: d})
}

func (s *Server) getExclusionEdit(w http.ResponseWriter, r *http.Request) {
	x, ok := s.findExclusion(w, r)
	if !ok {
		return
	}
	s.renderExclusionEdit(w, r, http.StatusOK, x, ruleInput(x.ExclusionRule), "")
}

func (s *Server) postExclusionEdit(w http.ResponseWriter, r *http.Request) {
	x, ok := s.findExclusion(w, r)
	if !ok {
		return
	}
	in := readExclusionInput(r)
	rule, msg := s.parseExclusion(in, x.Until)
	if msg != "" {
		s.renderExclusionEdit(w, r, http.StatusUnprocessableEntity, x, in, msg)
		return
	}
	if err := s.labelRule(r, &rule, x.ExclusionRule); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.UpdateExclusion(r.Context(), actor(r), x.ID, rule, s.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Regel oder Bereich ist inzwischen verschwunden.
			if _, still := s.findExclusionByID(r, x.ID); !still {
				s.renderError(w, r, http.StatusNotFound, "Diese Ausnahme gibt es nicht.")
				return
			}
		}
		if msg := exclusionStoreError(err); msg != "" {
			s.renderExclusionEdit(w, r, http.StatusUnprocessableEntity, x, in, msg)
			return
		}
		s.fail(w, r, err)
		return
	}
	if s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	http.Redirect(w, r, "/ausnahmen?ok=geaendert-ausnahme", http.StatusSeeOther)
}

func (s *Server) findExclusionByID(r *http.Request, id int64) (exclusionRow, bool) {
	d, err := s.loadExclusions(r, exclusionInput{})
	if err != nil {
		return exclusionRow{}, false
	}
	for _, x := range d.Rules {
		if x.ID == id {
			return x, true
		}
	}
	return exclusionRow{}, false
}

func (s *Server) findExclusion(w http.ResponseWriter, r *http.Request) (exclusionRow, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	d, err := s.loadExclusions(r, exclusionInput{})
	if err != nil {
		s.fail(w, r, err)
		return exclusionRow{}, false
	}
	for _, x := range d.Rules {
		if x.ID == id {
			return x, true
		}
	}
	s.renderError(w, r, http.StatusNotFound, "Diese Ausnahme gibt es nicht.")
	return exclusionRow{}, false
}

func (s *Server) getExclusionDelete(w http.ResponseWriter, r *http.Request) {
	x, ok := s.findExclusion(w, r)
	if !ok {
		return
	}
	what := "Ausnahme"
	if x.Action == "allow" {
		what = "Freigabe"
	}
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "Ausnahme löschen", Nav: "exclusions", Data: confirmData{
		Heading: what + " löschen?",
		Text:    "Für den Bereich gilt danach wieder, was allgemeiner eingestellt ist. Die PCs übernehmen das bei ihrer nächsten Verbindung.",
		Targets: []string{fmt.Sprintf("%s %s (%s)", exclusionKinds[x.Kind], x.Target, x.ScopeLabel)},
		Action:  fmt.Sprintf("/ausnahmen/%d/loeschen", x.ID), Button: what + " löschen", Cancel: "/ausnahmen",
	}})
}

func (s *Server) postExclusionDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.Store.DeleteExclusion(r.Context(), actor(r), id, s.Now()); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diese Ausnahme gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.Agents != nil {
		s.Agents.PolicyChanged()
	}
	http.Redirect(w, r, "/ausnahmen?ok=geloescht-ausnahme", http.StatusSeeOther)
}
