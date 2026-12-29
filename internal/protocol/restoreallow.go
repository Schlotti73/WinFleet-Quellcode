package protocol

import (
	"errors"
	"time"
	"unicode/utf8"
)

// Lokaler Vermerk für den Modus original von backup.restore (S8, S17): Ein
// Administrator setzt ihn am PC mit winfleet-agent restore-allow, er gilt
// RestoreAllowFor lang, restore-allow -off hebt ihn vorher auf. Der Server
// kann ihn weder setzen noch verlängern; der Agent meldet beides nur fürs
// Audit-Log. Eigener Pfad: Ein älterer Server antwortet mit 404, der Agent
// versucht es später wieder.

// PathRestoreAllow nimmt die Meldung an (mTLS).
const PathRestoreAllow = "/v1/backup/restore-allow"

// RestoreAllowFor ist die Gültigkeit des Vermerks.
const RestoreAllowFor = 24 * time.Hour

// MaxRestoreAllowBy begrenzt den Namen des Kontos.
const MaxRestoreAllowBy = 256

// RestoreAllow meldet einen gesetzten (Until nach SetAt) oder aufgehobenen
// (Until ohne Wert) Vermerk.
type RestoreAllow struct {
	SetAt time.Time `json:"set_at"` // wann am PC gesetzt oder aufgehoben
	Until time.Time `json:"until"`  // Ende der Gültigkeit, ohne Wert: aufgehoben
	By    string    `json:"by"`     // lokales Konto, etwa PC-01\admin
}

// Validate prüft die Meldung.
func (r RestoreAllow) Validate() error {
	switch {
	case r.SetAt.IsZero():
		return errors.New("set_at fehlt")
	case !r.Until.IsZero() && (!r.Until.After(r.SetAt) || r.Until.Sub(r.SetAt) > RestoreAllowFor):
		return errors.New("until außerhalb von 24 Stunden nach set_at")
	case r.By == "" || len(r.By) > MaxRestoreAllowBy || !utf8.ValidString(r.By) || !printable(r.By):
		return errors.New("by leer, zu lang oder mit Steuerzeichen")
	}
	return nil
}
