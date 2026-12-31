package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// PathUpdates nimmt den Stand der automatischen Suche nach Windows-Updates an
// (E34, mTLS). Wie das Inventar ist er kein Auftragsergebnis: Der Agent sucht
// täglich im Leerlauf, der Server behält nur den neuesten Stand. Der eigene
// Pfad statt eines Felds im Heartbeat hält ältere Server aus: Sie antworten
// mit 404, und die Verbindung läuft weiter.
const PathUpdates = "/v1/updates"

// Grenzen des Stands.
const (
	MaxPendingUpdates = 500
	MaxUpdatesBytes   = 1 << 20
	maxUpdateKBs      = 20
)

// UpdateSearchEvery ist der Abstand der automatischen Suche (E34).
const UpdateSearchEvery = 24 * time.Hour

// UpdateStatus ist das Ergebnis der letzten Suche nach Windows-Updates.
type UpdateStatus struct {
	// TriedAt ist der letzte Versuch, CheckedAt die letzte erfolgreiche
	// Suche; Updates gehört zu CheckedAt. Nach einem Fehlschlag bleiben
	// beide stehen, und Error nennt den Code des Versuchs.
	TriedAt   time.Time       `json:"tried_at"`
	CheckedAt time.Time       `json:"checked_at,omitzero"`
	Error     string          `json:"error,omitempty"`
	Detail    string          `json:"detail,omitempty"`
	Updates   []PendingUpdate `json:"updates"`
}

// PendingUpdate ist ein gefundenes, noch nicht installiertes Update. Skipped
// nennt den Grund, wenn es außerhalb des Umfangs von E14 liegt. Ausnahmen
// (E16) wendet der Agent hier nicht an: Der Server prüft sie mit der
// aufgelösten Policy, damit eine neue Ausnahme sofort in der Anzeige wirkt.
type PendingUpdate struct {
	ID      string   `json:"id"`
	KBs     []string `json:"kbs,omitempty"`
	Title   string   `json:"title"`
	Skipped string   `json:"skipped,omitempty"`

	// Ab MinAgentUpdateChoice (E48). Ältere Agents lassen alles leer, ältere
	// Server lesen darüber hinweg. UpdateID ist die volle Kennung von
	// Microsoft, nach ihr wird ausgewählt. Kind ist leer bei normalen Updates.
	UpdateID  string `json:"update_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Category  string `json:"category,omitempty"`   // Klassifizierung laut Microsoft
	Size      int64  `json:"size,omitempty"`       // Obergrenze des Downloads
	UserInput bool   `json:"user_input,omitempty"` // kann eine Eingabe verlangen
	Maker     string `json:"maker,omitempty"`      // nur Treiber
	Model     string `json:"model,omitempty"`      // nur Treiber: Gerät
	Date      string `json:"date,omitempty"`       // nur Treiber: JJJJ-MM-TT
}

// MinAgentUpdateChoice ist die erste Agent-Version, die optionale Updates und
// Treiber meldet und ausgewählte Updates installiert (E48).
const MinAgentUpdateChoice = "0.11.0"

// Arten von Updates, die nie automatisch installiert werden (E48).
const (
	UpdateOptional = "optional"
	UpdateDriver   = "driver"
	UpdateFeature  = "feature"
	UpdateOther    = "other"
)

var reUpdateID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// ValidUpdateID prüft eine UpdateID von Microsoft (kleingeschrieben).
func ValidUpdateID(s string) bool { return reUpdateID.MatchString(s) }

// Describe ist der Titel, bei Treibern mit dem Gerät: Hersteller nennen alle
// ihre Treiber oft gleich.
func (u PendingUpdate) Describe() string {
	if u.Model == "" || strings.Contains(u.Title, u.Model) {
		return u.Title
	}
	return u.Title + " · " + u.Model
}

// NeedsUser meldet, dass sich das Update nicht aus der Ferne installieren
// lässt, weil es eine Eingabe verlangen kann. Treiber melden das fast immer
// und laufen trotzdem still, sie sind davon ausgenommen (E48).
func (u PendingUpdate) NeedsUser() bool { return u.UserInput && u.Kind != UpdateDriver }

func (u PendingUpdate) validExtras() bool {
	switch u.Kind {
	case "", UpdateOptional, UpdateDriver, UpdateFeature, UpdateOther:
	default:
		return false
	}
	if u.Date != "" {
		if _, err := time.Parse(time.DateOnly, u.Date); err != nil {
			return false
		}
	}
	return (u.UpdateID == "" || ValidUpdateID(u.UpdateID)) && u.Size >= 0 &&
		updateText(u.Category, 100) && updateText(u.Maker, 100) && updateText(u.Model, 200)
}

// Validate prüft Form und Grenzen. Die Felder kommen vom PC und erscheinen im
// Webinterface.
func (s UpdateStatus) Validate() error {
	if s.TriedAt.IsZero() {
		return errors.New("tried_at fehlt")
	}
	if s.CheckedAt.After(s.TriedAt) {
		return errors.New("checked_at liegt nach tried_at")
	}
	if len(s.Updates) > MaxPendingUpdates {
		return fmt.Errorf("updates: mehr als %d", MaxPendingUpdates)
	}
	if !updateText(s.Error, 64) || !updateText(s.Detail, 300) {
		return errors.New("error oder detail ungültig")
	}
	for i, u := range s.Updates {
		if strings.TrimSpace(u.ID) == "" || !updateText(u.ID, 64) || !updateText(u.Title, MaxInventoryField) || !updateText(u.Skipped, 64) {
			return fmt.Errorf("updates[%d]: Feld leer, zu lang, kein UTF-8 oder Steuerzeichen", i)
		}
		if !u.validExtras() {
			return fmt.Errorf("updates[%d]: Kennung, Art oder Angaben zum Treiber ungültig", i)
		}
		if len(u.KBs) > maxUpdateKBs {
			return fmt.Errorf("updates[%d]: zu viele KB-Nummern", i)
		}
		for _, kb := range u.KBs {
			if !ValidKB(kb) {
				return fmt.Errorf("updates[%d]: KB-Nummer ungültig", i)
			}
		}
	}
	return nil
}

func updateText(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit && printable(s)
}

// ExcludedUpdate meldet, ob eine Ausnahme das Update sperrt. Es genügt eine
// seiner KB-Nummern oder seine UpdateID, wie beim Filter im Agent.
func (p Policy) ExcludedUpdate(u PendingUpdate, now time.Time) (bool, Exclusion) {
	for _, kb := range u.KBs {
		if ok, e := p.Excluded(ExclusionKB, kb, now); ok {
			return true, e
		}
	}
	if u.UpdateID != "" {
		return p.Excluded(ExclusionUpdate, u.UpdateID, now)
	}
	return false, Exclusion{}
}
