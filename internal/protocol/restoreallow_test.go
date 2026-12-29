package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestRestoreAllow(t *testing.T) {
	at := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	ok := []RestoreAllow{
		{SetAt: at, Until: at.Add(RestoreAllowFor), By: `PC-01\admin`},
		{SetAt: at, By: `PC-01\admin`}, // aufgehoben
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []RestoreAllow{
		{Until: at, By: "a"},
		{SetAt: at, Until: at.Add(RestoreAllowFor + time.Second), By: "a"},
		{SetAt: at, Until: at, By: "a"},
		{SetAt: at, Until: at.Add(-time.Hour), By: "a"},
		{SetAt: at, By: ""},
		{SetAt: at, By: "a\nb"},
		{SetAt: at, By: "\x1b[31m"},
		{SetAt: at, By: strings.Repeat("x", MaxRestoreAllowBy+1)},
		{SetAt: at, By: "\xff"},
	}
	for _, r := range bad {
		if r.Validate() == nil {
			t.Errorf("angenommen: %+v", r)
		}
	}
	var r RestoreAllow
	if err := DecodeStrict(strings.NewReader(`{"set_at":"2026-12-22T20:00:00Z","until":null,"by":"a","extra":1}`), &r); err == nil {
		t.Error("unbekanntes Feld angenommen")
	}
}
