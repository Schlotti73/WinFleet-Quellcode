package web

import (
	"encoding/json"
	"math"
	"net/http"
	"time"
)

// Countdown bis zur Abmeldung. Die Seite rendert die Restzeit in den Kopf,
// static/session.js zählt herunter und fragt bei 0 hier nach, bevor sie
// abmeldet: Ein anderer Tab kann die Sitzung inzwischen verlängert haben.
// Mit dem Kopf X-WinFleet-Refresh zählt die Anfrage nicht als Aktivität
// (Nachfragen), ohne ihn schon (Knopf „Verlängern“).

// sessionLeft liefert die Restzeit in ganzen Sekunden, aufgerundet, nie
// negativ.
func sessionLeft(expires, now time.Time) int {
	d := expires.Sub(now)
	if d <= 0 {
		return 0
	}
	return int(math.Ceil(d.Seconds()))
}

func (s *Server) getSessionLeft(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(struct {
		Left    int    `json:"left"`
		Ends    string `json:"ends"`
		CSRF    string `json:"csrf"` // für Seiten aus einer früheren Anmeldung
		Version string `json:"version"`
	}{sessionLeft(sess.Expires, s.Now()), sess.Expires.Local().Format("15:04"), sess.CSRF, s.Version})
}
