package protocol

import (
	"testing"
	"time"
)

func TestProgressIndexTotal(t *testing.T) {
	base := Progress{CommandID: NewID(), Seq: 1, At: time.Now(), Kind: ProgressPkgStart, Package: "7zip.7zip"}
	for _, c := range []struct {
		index, total int
		ok           bool
	}{
		{0, 0, true},   // ältere Agents: ohne Nummern
		{1, 7, true},   // Paket 1 von 7
		{7, 7, true},   // letztes Paket
		{0, 7, true},   // Gesamtzahl ohne Nummer
		{8, 7, false},  // Nummer über der Gesamtzahl
		{1, 0, false},  // Nummer ohne Gesamtzahl
		{-1, 7, false}, // negativ
		{0, -1, false},
		{1, MaxProgressTotal + 1, false},
	} {
		p := base
		p.Index, p.Total = c.index, c.total
		if err := p.Validate(); (err == nil) != c.ok {
			t.Errorf("Index %d von %d: err=%v, erwartet ok=%v", c.index, c.total, err, c.ok)
		}
	}
}
