package protocol

import (
	"errors"
	"time"
)

// PathAutoUpdate nimmt den Zustand der automatischen Installation von Windows
// an (E19, E36, mTLS). Ein eigener Pfad wie bei PathUpdates: Ein Server vor
// 0.10.1 antwortet mit 404, und die Verbindung läuft weiter.
const PathAutoUpdate = "/v1/auto-update"

// MaxAutoUpdateBytes begrenzt eine Meldung.
const MaxAutoUpdateBytes = 4 << 10

// AutoUpdateCheckEvery ist der Abstand, in dem der Agent die Richtlinie
// prüft, dazu beim Start und vor jedem Teil Windows Update.
const AutoUpdateCheckEvery = 6 * time.Hour

// AutoUpdateOff: Die automatische Installation ist abgeschaltet. Der andere
// Zustand ist AutoUpdateFailed.
const AutoUpdateOff = "off"

// AutoUpdateStatus ist das Ergebnis der letzten Prüfung.
type AutoUpdateStatus struct {
	CheckedAt time.Time `json:"checked_at"`
	State     string    `json:"state"`
	// ResetAt: Da war sie zuletzt wieder eingeschaltet, und der Agent hat
	// sie abgeschaltet. Das erste Abschalten zählt nicht.
	ResetAt time.Time `json:"reset_at,omitzero"`
	Detail  string    `json:"detail,omitempty"`
}

// Validate prüft Form und Grenzen. Detail erscheint im Webinterface.
func (s AutoUpdateStatus) Validate() error {
	if s.CheckedAt.IsZero() || s.ResetAt.After(s.CheckedAt) {
		return errors.New("checked_at fehlt oder liegt vor reset_at")
	}
	if s.State != AutoUpdateOff && s.State != AutoUpdateFailed {
		return errors.New("state unbekannt")
	}
	if !updateText(s.Detail, 300) {
		return errors.New("detail zu lang, kein UTF-8 oder Steuerzeichen")
	}
	return nil
}
