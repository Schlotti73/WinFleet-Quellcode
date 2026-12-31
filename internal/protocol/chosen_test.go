package protocol

import (
	"fmt"
	"testing"
	"time"
)

func TestRunNowUpdates(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("%08d-0000-0000-0000-000000000000", n) }
	var many []string
	for i := range MaxChosenUpdates + 1 {
		many = append(many, id(i))
	}
	wu := []Part{PartWU, PartReboot}
	now := time.Now()
	for name, c := range map[string]struct {
		p  RunNowParams
		ok bool
	}{
		"ausgewählt":       {RunNowParams{Parts: wu, Updates: []string{id(1), id(2)}}, true},
		"höchstens":        {RunNowParams{Parts: wu, Updates: many[1:]}, true},
		"zu viele":         {RunNowParams{Parts: wu, Updates: many}, false},
		"mit winget":       {RunNowParams{Parts: []Part{PartWinget, PartWU}, Updates: []string{id(1)}}, false},
		"ohne wu":          {RunNowParams{Parts: []Part{PartReboot}, Updates: []string{id(1)}}, false},
		"doppelt":          {RunNowParams{Parts: wu, Updates: []string{id(1), id(1)}}, false},
		"KB statt ID":      {RunNowParams{Parts: wu, Updates: []string{"KB5072033"}}, false},
		"mit Suchausdruck": {RunNowParams{Parts: wu, Updates: []string{id(1) + "' or 1=1"}}, false},
	} {
		if _, err := NewCommand(NewID(), CmdRunNow, c.p, now, time.Hour); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ohne Auswahl bleibt der Auftrag byte-gleich, ältere Agents lehnen
	// unbekannte Felder ab.
	if c, _ := NewCommand(NewID(), CmdRunNow, RunNowParams{Parts: wu}, now, time.Hour); string(c.Params) != `{"parts":["wu","reboot"]}` {
		t.Errorf("%s", c.Params)
	}
}
