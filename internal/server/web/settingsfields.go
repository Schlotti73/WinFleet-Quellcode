package web

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Gemeinsames der beiden Einstellungsformulare (E43): Ein angekreuztes
// „erben“ darf nie still einen geänderten Wert verwerfen. Das Formular
// schickt deshalb je Feld mit, was es beim Laden zeigte (stand_…) und was
// geerbt gälte (geerbt_…). Weicht der abgeschickte Wert von beidem ab und
// „erben“ ist trotzdem angekreuzt, speichert der Server nichts. Mit Skript
// (static/settings.js) kommt es dazu nicht, weil geerbte Felder gesperrt
// sind, bis jemand das Häkchen wegnimmt.

// settingField ist ein Feld eines Einstellungsformulars.
type settingField struct {
	Key  string   // Name im Formular: erben_<Key>, stand_<Key>, data-key
	Keys []string // gespeicherte Schlüssel, meist nur Key
	Name string   // für Meldungen
	// Read liest den Wert aus dem Formular. nil ohne Fehler heißt: Das
	// Formular hat das Feld nicht, der gespeicherte Wert bleibt.
	Read func(url.Values) (map[string]json.RawMessage, error)
}

// inheritWord ist die Beschriftung des Häkchens: global gibt es nichts zu
// erben, dort heißt es „Standard“.
func (sc scopeInfo) inheritWord() string {
	if sc.Scope == store.ScopeGlobal {
		return "Standard"
	}
	return "erben"
}

// parseFields liest alle Felder. „erben“ entfernt die Schlüssel im Bereich.
func parseFields(f url.Values, fields []settingField, word string) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	var changed []string
	for _, fd := range fields {
		v, err := fd.Read(f)
		if f.Get("erben_"+fd.Key) != "1" {
			if err != nil {
				return nil, err
			}
			maps.Copy(out, v)
			continue
		}
		if f.Has("stand_" + fd.Key) {
			got := fingerprint(v)
			if err != nil || (v != nil && got != f.Get("stand_"+fd.Key) && got != f.Get("geerbt_"+fd.Key)) {
				changed = append(changed, fd.Name)
			}
		}
		for _, k := range fd.Keys {
			out[k] = nil
		}
	}
	if len(changed) > 0 {
		return nil, fmt.Errorf("%s: Wert geändert, aber „%s“ ist noch angekreuzt. Es wurde nichts gespeichert. Nehmen Sie das Häkchen weg, wenn der neue Wert gelten soll.",
			strings.Join(changed, ", "), word)
	}
	return out, nil
}

// fingerprint schreibt Werte so, dass sich Formular und gespeicherter Stand
// vergleichen lassen: Die Reihenfolge von Wochentagen und Teilen zählt nicht.
func fingerprint(v map[string]json.RawMessage) string {
	out := map[string]json.RawMessage{}
	for k, raw := range v {
		switch k {
		case policy.KeyWindows, policy.KeyBackupWindows:
			ws := []protocol.Window{}
			if json.Unmarshal(raw, &ws) == nil {
				for i := range ws {
					ws[i].Days = slices.Clone(ws[i].Days)
					slices.Sort(ws[i].Days)
				}
				raw, _ = json.Marshal(ws)
			}
		case policy.KeyParts:
			var ps []string
			if json.Unmarshal(raw, &ps) == nil {
				slices.Sort(ps)
				raw, _ = json.Marshal(ps)
			}
		}
		out[k] = raw
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// pick sind die Werte der Schlüssel eines Feldes.
func pick(all map[string]json.RawMessage, keys []string) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, k := range keys {
		out[k] = all[k]
	}
	return out
}

func rawValue(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// lastValue liest einen Schieberegler: Vor dem Häkchen steht ein
// verstecktes Feld mit 0, damit „aus“ und „Feld fehlt“ (altes Formular)
// verschieden sind. Der letzte Wert zählt.
func lastValue(f url.Values, name string) (on, present bool) {
	v := f[name]
	if len(v) == 0 {
		return false, false
	}
	return v[len(v)-1] == "1", true
}

// fieldView ist ein Feld für die Vorlage: Häkchen „erben“, geerbter Wert
// und die Bereiche darunter, für die etwas anderes gilt.
type fieldView struct {
	Key, Word        string
	Own              bool
	Stand, Inherited string // fingerprint beim Laden und geerbt
	Parent           settingRow
	Deviations       []deviation
	More             int
	All              string // Übersicht mit allen Bereichen
}

// Hint erklärt ein gesperrtes Feld.
func (v fieldView) Hint() string {
	if v.Word == "erben" {
		return "Geerbt (" + v.Parent.Origin + "). Zum Ändern „erben“ abwählen."
	}
	return "Standard von WinFleet. Zum Ändern „" + v.Word + "“ abwählen."
}

// deviation ist ein Bereich mit eigenem Wert: „Gruppe Büro (alle 12 Stunden)“.
type deviation struct{ Label, Path, Value string }

// maxDeviations begrenzt die Liste unter einem Feld; die Übersicht der
// Einstellungen zeigt alle.
const maxDeviations = 10

// below sind die Gruppen und aktiven PCs unterhalb des Bereichs, die
// irgendeine eigene Einstellung haben: bei global alle, bei einer Gruppe
// ihre PCs.
func (s *Server) below(ctx context.Context, sc scopeInfo, d policy.Data) ([]scopeInfo, error) {
	if sc.Scope == store.ScopePC {
		return nil, nil
	}
	has := map[[2]string]bool{}
	for _, st := range d.Settings {
		has[[2]string{st.Scope, st.ScopeID}] = true
	}
	var out []scopeInfo
	if sc.Scope == store.ScopeGlobal {
		groups, err := s.Store.ListGroups(ctx)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			if id := strconv.FormatInt(g.ID, 10); has[[2]string{store.ScopeGroup, id}] {
				out = append(out, groupScope(g))
			}
		}
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if a.Status == store.StatusActive && has[[2]string{store.ScopePC, a.ID}] && (sc.Scope == store.ScopeGlobal || a.GroupID == sc.GroupID) {
			out = append(out, pcScope(a))
		}
	}
	return out, nil
}

// deviationsFor sammelt je Feld die Bereiche mit eigenem Wert. value liefert
// den Text, der für den Bereich gilt; suffix ergänzt den Link.
func deviationsFor(below []scopeInfo, d policy.Data, fields []settingField, suffix string, value func(scopeInfo) map[string]settingRow) map[string][]deviation {
	own := map[[3]string]bool{}
	for _, st := range d.Settings {
		own[[3]string{st.Scope, st.ScopeID, st.Key}] = true
	}
	out := map[string][]deviation{}
	for _, b := range below {
		var rows map[string]settingRow
		for _, fd := range fields {
			if !slices.ContainsFunc(fd.Keys, func(k string) bool { return own[[3]string{b.Scope, b.ID, k}] }) {
				continue
			}
			if rows == nil {
				rows = value(b)
			}
			label := b.Label
			if b.Scope == store.ScopePC {
				label = b.Agent.Hostname
			}
			out[fd.Key] = append(out[fd.Key], deviation{Label: label, Path: b.Path + suffix, Value: rows[fd.Key].Value})
		}
	}
	return out
}

// fieldViews baut die Ansicht aller Felder. shown sind die gespeicherten
// (eigenen oder geerbten) Werte, parent die geerbten.
func fieldViews(sc scopeInfo, fields []settingField, own map[string]bool, shown, parent map[string]json.RawMessage, rows map[string]settingRow, dev map[string][]deviation) map[string]fieldView {
	out := map[string]fieldView{}
	for _, fd := range fields {
		v := fieldView{Key: fd.Key, Word: sc.inheritWord(), Stand: fingerprint(pick(shown, fd.Keys)), Inherited: fingerprint(pick(parent, fd.Keys)),
			Own: slices.ContainsFunc(fd.Keys, func(k string) bool { return own[k] }), Parent: rows[fd.Key], Deviations: dev[fd.Key], All: "/einstellungen"}
		if policy.IsBackupKey(fd.Key) {
			v.All = pathBackupDefaults
		}
		if len(v.Deviations) > maxDeviations {
			v.More = len(v.Deviations) - maxDeviations
			v.Deviations = v.Deviations[:maxDeviations]
		}
		out[fd.Key] = v
	}
	return out
}

// postedOwn übernimmt nach einem Fehler die abgeschickten Häkchen.
func postedOwn(views map[string]fieldView, f url.Values) {
	for k, v := range views {
		v.Own = f.Get("erben_"+k) != "1"
		views[k] = v
	}
}

// withChoice ergänzt eine Auswahlliste um Werte, die sie nicht anbietet,
// damit das Formular einen anders gesetzten Wert zeigt statt ihn zu ersetzen.
func withChoice(list []int, more ...int) []int {
	out := slices.Clone(list)
	for _, n := range more {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// postedText ist der abgeschickte Text eines Feldes, sonst der bisherige.
func postedText(f url.Values, name, old string) string {
	if f.Has(name) {
		return f.Get(name)
	}
	return old
}

func postedFlag(f url.Values, name string, old bool) bool {
	if on, ok := lastValue(f, name); ok {
		return on
	}
	return old
}

// postedWindows füllt die Fenster mit den abgeschickten Angaben.
func postedWindows(f url.Values, rows []windowRow) []windowRow {
	for i := range rows {
		start, dur := fmt.Sprintf("w%d_beginn", i), fmt.Sprintf("w%d_dauer", i)
		if !f.Has(start) {
			continue
		}
		rows[i].Start, rows[i].Days = f.Get(start), map[int]bool{}
		for _, v := range f[fmt.Sprintf("w%d_tag", i)] {
			if n, err := strconv.Atoi(v); err == nil {
				rows[i].Days[n] = true
			}
		}
		if n, err := strconv.Atoi(f.Get(dur)); err == nil {
			rows[i].Minutes = n
		}
	}
	return rows
}

func globalScope() scopeInfo {
	return scopeInfo{Scope: store.ScopeGlobal, Label: "Global (alle PCs)", Path: "/einstellungen/global"}
}

func groupScope(g store.Group) scopeInfo {
	return scopeInfo{Scope: store.ScopeGroup, ID: strconv.FormatInt(g.ID, 10), Label: "Gruppe " + g.Name, GroupID: g.ID, GroupName: g.Name,
		Path: fmt.Sprintf("/einstellungen/gruppe/%d", g.ID)}
}

func pcScope(a store.Agent) scopeInfo {
	return scopeInfo{Scope: store.ScopePC, ID: a.ID, Label: "PC " + a.Hostname, Agent: a, GroupID: a.GroupID, Path: "/einstellungen/pc/" + a.ID}
}

// Back ist, wohin „Abbrechen“ führt: beim PC zu ihm zurück.
func (sc scopeInfo) Back() string {
	if sc.Scope == store.ScopePC {
		return "/pcs/" + sc.ID
	}
	return "/einstellungen"
}

// BackBackup ist dasselbe für das Formular der Sicherung.
func (sc scopeInfo) BackBackup() string {
	if sc.Scope == store.ScopePC {
		return sc.Back()
	}
	return pathBackupDefaults
}

// pathBackupDefaults ist die Übersicht der Sicherungsvorgaben.
const pathBackupDefaults = "/einstellungen/sicherung"

// savedLink ergänzt die Meldung „Gespeichert“ um den Weg zurück zum PC.
func (sc scopeInfo) savedLink(msg string) *pageLink {
	if msg == "" || sc.Scope != store.ScopePC {
		return nil
	}
	return &pageLink{Href: sc.Back(), Text: "Zurück zu " + sc.Agent.Hostname}
}
