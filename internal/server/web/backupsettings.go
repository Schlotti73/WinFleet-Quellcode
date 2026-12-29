package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Einstellungen der Datensicherung je Bereich (B4): einschalten,
// Sicherungsfenster, Ausschlüsse und die übrigen Werte der Sicherungs-Policy.
// Sie stehen auf einer eigenen Seite neben Zeitplan und Neustart, weil sie
// erst ab Agent 0.10.0 wirken und das Abschalten das Passwort braucht (I16).

// backupForm sind die Daten der Seite.
type backupForm struct {
	Scope       scopeInfo
	Fields      map[string]fieldView // je Schlüssel, siehe backupFields
	Geerbt      backupValues         // was ohne eigene Werte gälte
	ParentRules []policy.BackupRuleView
	MinDefender string
	Rules       string // eigene Regeln, eine je Zeile
	Hits        ruleHits
	// Agent-Version eines PCs unter MinAgentBackup: Die Sicherung wirkt dort
	// erst nach dem Update („Agent zu alt“, I5).
	TooOld    bool
	MinAgent  string
	MaxRules  int
	MaxRead   int
	MaxDue    int
	DayOrder  []int
	DayNames  []string
	Durations []int
	backupValues
}

// backupValues sind die Werte in den Feldern des Formulars.
type backupValues struct {
	Enabled    bool
	Windows    []windowRow
	CatchUp    string
	SystemDirs bool
	Bandwidth  string // KB/s, 0 ohne Grenze
	HyperV     bool
	Metered    bool
	FullRead   string
	Defender   bool // bei jeder Sicherung bei Defender ausnehmen, nicht nur der ersten (E37)
	Overdue    string
	KeepDays   string // Aufbewahrung (S10)
	KeepMonths string
}

func yesNo(b bool) string {
	if b {
		return "ja"
	}
	return "nein"
}

// backupRows beschreibt die aufgelöste Sicherung je Schlüssel.
func backupRows(e policy.BackupEffective) map[string]settingRow {
	p := e.Policy
	enabled := "aus"
	if e.Enabled {
		enabled = "eingeschaltet"
	}
	windows := "kein Fenster (nur „Jetzt sichern“)"
	if len(p.Windows) > 0 {
		windows = windowsText(p.Windows)
	}
	bandwidth := "ohne Grenze"
	if p.BandwidthKBps > 0 {
		bandwidth = fmt.Sprintf("%d KB/s", p.BandwidthKBps)
	}
	defender := "nur bei der ersten Sicherung"
	if p.DefenderExclusion == protocol.DefenderAlways {
		defender = "bei jeder Sicherung"
	}
	rows := map[string]settingRow{
		policy.KeyBackupEnabled:    {Value: enabled},
		policy.KeyBackupWindows:    {Value: windows},
		policy.KeyBackupCatchUp:    {Value: fmt.Sprintf("nach %d Minuten", p.CatchUpMinutes)},
		policy.KeyBackupSystemDirs: {Value: yesNo(p.SystemDirs)},
		policy.KeyBackupBandwidth:  {Value: bandwidth},
		policy.KeyBackupHyperV:     {Value: yesNo(p.HyperV)},
		policy.KeyBackupMetered:    {Value: yesNo(p.Metered)},
		policy.KeyBackupFullRead:   {Value: fmt.Sprintf("alle %d Tage", p.FullReadDays)},
		policy.KeyBackupDefender:   {Value: defender},
		policy.KeyBackupOverdue:    {Value: fmt.Sprintf("nach %d Tagen", e.OverdueDays)},
		policy.KeyBackupKeepDays:   {Value: fmt.Sprintf("%d Tage mit Stand", e.Retention.Daily)},
		policy.KeyBackupKeepMonths: {Value: fmt.Sprintf("%d Monate mit Stand", e.Retention.Monthly)},
	}
	for k, r := range rows {
		r.Key, r.Origin = k, e.Origins[k].Label()
		rows[k] = r
	}
	return rows
}

// backupScope löst die Sicherung des Bereichs mit den Einstellungen all auf.
func backupScope(sc scopeInfo, d policy.Data, all []store.Setting) policy.BackupEffective {
	return policy.ResolveBackup(sc.target(d), all, policy.BackupExtra{})
}

// upTo sind die Einstellungen, die im Bereich gelten: die geerbten und die
// eigenen, ohne die spezifischerer Bereiche.
func upTo(sc scopeInfo, all []store.Setting) []store.Setting {
	out := inherited(sc, all)
	for _, st := range all {
		if st.Scope == sc.Scope && st.ScopeID == sc.ID {
			out = append(out, st)
		}
	}
	return out
}

func newBackupValues(e policy.BackupEffective) backupValues {
	p := e.Policy
	return backupValues{Enabled: e.Enabled, Windows: windowRows(p.Windows), CatchUp: strconv.Itoa(p.CatchUpMinutes), SystemDirs: p.SystemDirs,
		Bandwidth: strconv.Itoa(p.BandwidthKBps), HyperV: p.HyperV, Metered: p.Metered, FullRead: strconv.Itoa(p.FullReadDays),
		Defender: p.DefenderExclusion == protocol.DefenderAlways, Overdue: strconv.Itoa(e.OverdueDays),
		KeepDays: strconv.Itoa(e.Retention.Daily), KeepMonths: strconv.Itoa(e.Retention.Monthly)}
}

// backupRaw sind die Werte der aufgelösten Sicherung je Schlüssel.
func backupRaw(e policy.BackupEffective) map[string]json.RawMessage {
	p := e.Policy
	ws := p.Windows
	if ws == nil {
		ws = []protocol.Window{}
	}
	return map[string]json.RawMessage{policy.KeyBackupEnabled: rawValue(e.Enabled), policy.KeyBackupWindows: rawValue(ws), policy.KeyBackupCatchUp: rawValue(p.CatchUpMinutes),
		policy.KeyBackupSystemDirs: rawValue(p.SystemDirs), policy.KeyBackupBandwidth: rawValue(p.BandwidthKBps), policy.KeyBackupHyperV: rawValue(p.HyperV),
		policy.KeyBackupMetered: rawValue(p.Metered), policy.KeyBackupFullRead: rawValue(p.FullReadDays),
		policy.KeyBackupDefender: rawValue(p.DefenderExclusion == protocol.DefenderAlways), policy.KeyBackupOverdue: rawValue(e.OverdueDays),
		policy.KeyBackupKeepDays: rawValue(e.Retention.Daily), policy.KeyBackupKeepMonths: rawValue(e.Retention.Monthly)}
}

// buildBackupForm füllt das Formular mit den gespeicherten Werten, eigenen
// oder geerbten. Mit posted (nach einem Fehler) stehen stattdessen die
// Eingaben darin.
func (s *Server) buildBackupForm(ctx context.Context, sc scopeInfo, d policy.Data, posted url.Values) (backupForm, error) {
	parent, now := backupScope(sc, d, inherited(sc, d.Settings)), backupScope(sc, d, upTo(sc, d.Settings))
	f := backupForm{Scope: sc, backupValues: newBackupValues(now), Geerbt: newBackupValues(parent), ParentRules: parent.Rules,
		MinAgent: protocol.MinAgentBackup, MaxRules: protocol.MaxBackupRules, MaxRead: protocol.MaxFullReadDays,
		MinDefender: protocol.MinAgentDefenderExclusion, MaxDue: policy.MaxOverdueDays, DayOrder: dayOrder, DayNames: dayNames}
	below, err := s.below(ctx, sc, d)
	if err != nil {
		return f, err
	}
	dev := deviationsFor(below, d, backupFields, "/sicherung", func(x scopeInfo) map[string]settingRow {
		return backupRows(backupScope(x, d, upTo(x, d.Settings)))
	})
	f.Fields = fieldViews(sc, backupFields, ownKeys(sc, d, policy.ValidateBackupValue), backupRaw(now), backupRaw(parent), backupRows(parent), dev)
	for _, st := range d.Settings {
		if st.Scope == sc.Scope && st.ScopeID == sc.ID && st.Key == policy.KeyBackupRules {
			var rules []string
			json.Unmarshal(st.Value, &rules)
			f.Rules = strings.Join(rules, "\n")
		}
	}
	if posted != nil {
		postedOwn(f.Fields, posted)
		f.Windows = postedWindows(posted, f.Windows)
		for name, v := range map[string]*string{"nachholen": &f.CatchUp, "bandbreite": &f.Bandwidth, "voll_lesen": &f.FullRead, "ueberfaellig": &f.Overdue,
			"tage": &f.KeepDays, "monate": &f.KeepMonths, "regeln": &f.Rules} {
			*v = postedText(posted, name, *v)
		}
		for name, v := range map[string]*bool{"sicherung": &f.Enabled, "systemordner": &f.SystemDirs, "hyperv": &f.HyperV, "getaktet": &f.Metered, "defender": &f.Defender} {
			*v = postedFlag(posted, name, *v)
		}
	}
	f.Windows, f.Durations = pairWindows(f.Windows, f.Geerbt.Windows)
	// Auch bei ausgeschalteter Sicherung zeigen, dass der Agent zu alt wäre.
	if v := sc.Agent.AgentVersion; sc.Scope == store.ScopePC && (v == "" || release.Compare(v, protocol.MinAgentBackup) < 0) {
		f.TooOld = true
	}
	return f, nil
}

// backupNumber ist ein Feld mit einer Zahl zwischen lo und hi.
func backupNumber(key, field, name, msg string, lo, hi int) settingField {
	return settingField{key, []string{key}, name, func(f url.Values) (map[string]json.RawMessage, error) {
		n, err := strconv.Atoi(strings.TrimSpace(f.Get(field)))
		if err != nil || n < lo || n > hi {
			return nil, errors.New(msg)
		}
		return map[string]json.RawMessage{key: rawValue(n)}, nil
	}}
}

// backupFlag ist ein Schieberegler.
func backupFlag(key, field, name string) settingField {
	return settingField{key, []string{key}, name, func(f url.Values) (map[string]json.RawMessage, error) {
		on, ok := lastValue(f, field)
		if !ok {
			return nil, nil
		}
		return map[string]json.RawMessage{key: rawValue(on)}, nil
	}}
}

// backupFields sind die Felder des Formulars außer den Ausschlüssen, die
// alle Bereiche zusammenlegen und deshalb nichts erben.
var backupFields = []settingField{
	backupFlag(policy.KeyBackupEnabled, "sicherung", "Sicherung"),
	{policy.KeyBackupWindows, []string{policy.KeyBackupWindows}, "Sicherungsfenster", func(f url.Values) (map[string]json.RawMessage, error) {
		ws, err := parseWindows(f, "Sicherungsfenster")
		if err != nil {
			return nil, err
		}
		b := rawValue(ws)
		if err := policy.ValidateBackupValue(policy.KeyBackupWindows, b); err != nil {
			return nil, err
		}
		return map[string]json.RawMessage{policy.KeyBackupWindows: b}, nil
	}},
	backupNumber(policy.KeyBackupCatchUp, "nachholen", "Nachholen", "Nachholen: 0 bis 240 Minuten", 0, 240),
	backupFlag(policy.KeyBackupSystemDirs, "systemordner", "Windows und Programme mitsichern"),
	backupFlag(policy.KeyBackupHyperV, "hyperv", "Hyper-V-VMs sichern"),
	backupFlag(policy.KeyBackupMetered, "getaktet", "Getaktete Verbindungen"),
	backupNumber(policy.KeyBackupBandwidth, "bandbreite", "Upload", fmt.Sprintf("Bandbreite: 0 (ohne Grenze) bis %d KB/s", protocol.MaxBandwidthKBps), 0, protocol.MaxBandwidthKBps),
	backupNumber(policy.KeyBackupFullRead, "voll_lesen", "Alle Dateien neu lesen", fmt.Sprintf("Alles neu lesen: 1 bis %d Tage", protocol.MaxFullReadDays), 1, protocol.MaxFullReadDays),
	backupFlag(policy.KeyBackupDefender, "defender", "Defender-Ausnahme"),
	backupNumber(policy.KeyBackupKeepDays, "tage", "Tagesstände", "Aufbewahrung: 1 bis 3650 Tage mit Stand", 1, 3650),
	backupNumber(policy.KeyBackupKeepMonths, "monate", "Monatsstände", "Aufbewahrung: 0 bis 1200 Monate mit Stand", 0, 1200),
	backupNumber(policy.KeyBackupOverdue, "ueberfaellig", "Überfällig", fmt.Sprintf("Überfällig nach: 1 bis %d Tagen", policy.MaxOverdueDays), 1, policy.MaxOverdueDays),
}

// parseBackupSettings liest das Formular. Ein angekreuztes „erben“ entfernt
// den Schlüssel im Bereich; eine leere Liste der Regeln ebenso.
func parseBackupSettings(f url.Values, word string) (map[string]json.RawMessage, error) {
	out, err := parseFields(f, backupFields, word)
	if err != nil {
		return nil, err
	}
	rules, err := parseRules(f.Get("regeln"))
	if err != nil {
		return nil, err
	}
	out[policy.KeyBackupRules] = nil
	if len(rules) > 0 {
		b := rawValue(rules)
		if err := policy.ValidateBackupValue(policy.KeyBackupRules, b); err != nil {
			return nil, err
		}
		out[policy.KeyBackupRules] = b
	}
	return out, nil
}

// parseRules liest die Ausschlüsse, eine Regel je Zeile; leere Zeilen und
// doppelte (ohne Rücksicht auf Groß- und Kleinschreibung) fallen weg.
func parseRules(text string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[strings.ToLower(line)] {
			continue
		}
		if _, err := protocol.ParseBackupRule(line); err != nil {
			return nil, fmt.Errorf("Ausschluss in Zeile %d (%s): %v", i+1, line, err)
		}
		seen[strings.ToLower(line)] = true
		out = append(out, line)
	}
	if len(out) > protocol.MaxBackupRules {
		return nil, fmt.Errorf("Höchstens %d Ausschlüsse je Bereich", protocol.MaxBackupRules)
	}
	return out, nil
}

// apply ersetzt die eigenen Werte des Bereichs durch values, wie SetSettings
// es tun wird.
func apply(sc scopeInfo, all []store.Setting, values map[string]json.RawMessage) []store.Setting {
	var out []store.Setting
	for _, st := range all {
		if st.Scope == sc.Scope && st.ScopeID == sc.ID {
			if _, ok := values[st.Key]; ok {
				continue
			}
		}
		out = append(out, st)
	}
	for k, v := range values {
		if v != nil {
			out = append(out, store.Setting{Scope: sc.Scope, ScopeID: sc.ID, Key: k, Value: v})
		}
	}
	return out
}

// needsPassword nennt, was an der Änderung das Passwort braucht (I16):
// die Sicherung des Bereichs abschalten, die Aufbewahrung verkürzen, den
// Agent bei jeder Sicherung bei Defender ausnehmen (E37) oder einen neuen Ausschluss,
// der ein ganzes Laufwerk, alle Profile oder \Users trifft. Leer: nichts davon.
func needsPassword(sc scopeInfo, d policy.Data, values map[string]json.RawMessage) string {
	before := backupScope(sc, d, upTo(sc, d.Settings))
	after := backupScope(sc, d, upTo(sc, apply(sc, d.Settings, values)))
	var what []string
	if before.Enabled && !after.Enabled {
		what = append(what, "Sicherung abschalten")
	}
	if after.Retention.Daily < before.Retention.Daily || after.Retention.Monthly < before.Retention.Monthly {
		what = append(what, "Aufbewahrung verkürzen")
	}
	if after.Policy.DefenderExclusion == protocol.DefenderAlways && before.Policy.DefenderExclusion != protocol.DefenderAlways {
		what = append(what, "Defender-Ausnahme bei jeder Sicherung")
	}
	old := map[string]bool{}
	for _, r := range before.Rules {
		old[strings.ToLower(r.Rule)] = true
	}
	for _, r := range after.Rules {
		if old[strings.ToLower(r.Rule)] {
			continue
		}
		if br, err := protocol.ParseBackupRule(r.Rule); err == nil && br.Broad() {
			what = append(what, "Ausschluss "+r.Rule)
		}
	}
	if len(what) == 0 {
		return ""
	}
	return strings.Join(what, ", ") + " (" + sc.Label + ")"
}

// settingsScope liest Bereich und Einstellungen; bei false ist die Antwort
// schon geschrieben.
func (s *Server) settingsScope(w http.ResponseWriter, r *http.Request) (scopeInfo, policy.Data, bool) {
	sc, err := s.scopeFrom(r)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen Bereich gibt es nicht.")
		return sc, policy.Data{}, false
	} else if err != nil {
		s.fail(w, r, err)
		return sc, policy.Data{}, false
	}
	d, err := policy.Load(r.Context(), s.Store)
	if err != nil {
		s.fail(w, r, err)
		return sc, d, false
	}
	return sc, d, true
}

func (s *Server) getBackupSettings(w http.ResponseWriter, r *http.Request) {
	sc, d, ok := s.settingsScope(w, r)
	if !ok {
		return
	}
	s.renderBackupSettings(w, r, sc, d, nil, "")
}

// renderBackupSettings zeigt das Formular; mit errText als Antwort auf eine
// Eingabe, die nicht gespeichert wurde.
func (s *Server) renderBackupSettings(w http.ResponseWriter, r *http.Request, sc scopeInfo, d policy.Data, posted url.Values, errText string) {
	f, err := s.buildBackupForm(r.Context(), sc, d, posted)
	if err == nil {
		f.Hits, err = s.loadRuleHits(r.Context(), sc, d)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := page{Title: "Sicherung " + sc.Label, Nav: "settings-backup", Message: flash(r), Error: errText, Data: f}
	p.MessageLink = sc.savedLink(p.Message)
	status := http.StatusOK
	if errText != "" {
		status = http.StatusUnprocessableEntity
	}
	s.render(w, r, status, "settings_backup.html", p)
}

func (s *Server) postBackupSettings(w http.ResponseWriter, r *http.Request) {
	sc, d, ok := s.settingsScope(w, r)
	if !ok {
		return
	}
	values, perr := parseBackupSettings(r.PostForm, sc.inheritWord())
	if perr != nil {
		s.renderBackupSettings(w, r, sc, d, r.PostForm, perr.Error())
		return
	}
	if what := needsPassword(sc, d, values); what != "" && !s.confirmPassword(w, r, what, sc.Path+"/sicherung") {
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
	http.Redirect(w, r, sc.Path+"/sicherung?ok=gespeichert", http.StatusSeeOther)
}
