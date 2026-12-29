package protocol

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// DefenderStatus ist der Stand von Microsoft Defender auf einem PC (E20). Der
// Agent prüft ihn täglich und schickt den letzten Stand mit jedem Heartbeat.
type DefenderStatus struct {
	CheckedAt time.Time `json:"checked_at"`
	// Present ist falsch, wenn Defender nicht abfragbar ist.
	Present bool `json:"present"`
	// Mode ist AMRunningMode: Normal, wenn Defender der aktive Virenschutz
	// ist; sonst etwa Passive Mode oder EDR Block Mode.
	Mode             string    `json:"mode,omitempty"`
	AntivirusEnabled bool      `json:"antivirus_enabled"`
	RealTime         bool      `json:"realtime"`
	SignatureVersion string    `json:"signature_version,omitempty"`
	SignatureUpdated time.Time `json:"signature_updated,omitzero"`
	ProductVersion   string    `json:"product_version,omitempty"`
	// Letzter automatischer Update-Versuch des Agents und sein Fehler (leer:
	// erfolgreich oder keiner nötig).
	UpdateTriedAt time.Time `json:"update_tried_at,omitzero"`
	UpdateError   string    `json:"update_error,omitempty"`
}

// Schwellen nach E20.
const (
	// DefenderUpdateAfter: So alt dürfen die Definitionen werden, bevor der
	// Agent selbst ein Update anstößt.
	DefenderUpdateAfter = 24 * time.Hour
	// DefenderStaleAfter: Ab diesem Alter meldet der Server „Defender
	// veraltet“.
	DefenderStaleAfter = 3 * 24 * time.Hour
)

// DefenderModeNormal ist AMRunningMode, wenn Defender der aktive Virenschutz ist.
const DefenderModeNormal = "Normal"

// Active meldet, ob Defender der aktive Virenschutz ist. Ein leerer Modus
// (ältere Windows-Versionen) gilt als aktiv, wenn der Virenschutz an ist.
func (d DefenderStatus) Active() bool {
	return d.Present && d.AntivirusEnabled && (d.Mode == "" || strings.EqualFold(d.Mode, DefenderModeNormal))
}

// SignatureAge ist das Alter der Definitionen; 0, wenn unbekannt. Ob sie
// veraltet sind, sagt SignatureOlder, das Unbekanntes mitzählt.
func (d DefenderStatus) SignatureAge(now time.Time) time.Duration {
	if d.SignatureUpdated.IsZero() {
		return 0
	}
	return now.Sub(d.SignatureUpdated)
}

// SignatureOlder meldet, ob die Definitionen mindestens limit alt sind. Ohne
// Zeitpunkt gilt das auch: So meldet Defender sich etwa, wenn gar keine
// Definitionen da sind, und gerade dann ist ein Update nötig.
func (d DefenderStatus) SignatureOlder(now time.Time, limit time.Duration) bool {
	return d.SignatureUpdated.IsZero() || d.SignatureAge(now) >= limit
}

// Validate prüft Form und Grenzen. Die Felder kommen vom PC und erscheinen im
// Webinterface.
func (d DefenderStatus) Validate() error {
	if d.CheckedAt.IsZero() {
		return errors.New("defender.checked_at fehlt")
	}
	for name, v := range map[string]string{"mode": d.Mode, "signature_version": d.SignatureVersion,
		"product_version": d.ProductVersion} {
		if !utf8.ValidString(v) || len(v) > 64 || !printable(v) {
			return errors.New("defender." + name + ": ungültig")
		}
	}
	if !utf8.ValidString(d.UpdateError) || utf8.RuneCountInString(d.UpdateError) > 500 || !printable(d.UpdateError) {
		return errors.New("defender.update_error: ungültig")
	}
	return nil
}

// DefenderUpdateData ist Result.Data von defender.update.
type DefenderUpdateData struct {
	Before DefenderStatus `json:"before"`
	After  DefenderStatus `json:"after"`
}
