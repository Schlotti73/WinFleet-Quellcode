package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestUpdateStatusValidate(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	ok := func() UpdateStatus {
		return UpdateStatus{TriedAt: now, CheckedAt: now, Updates: []PendingUpdate{
			{ID: "KB5072033", KBs: []string{"KB5072033"}, Title: "Kumulatives Update"},
			{ID: "update:0fa1201d", Title: "Treiber", Skipped: "driver", UpdateID: "0fa1201d-4330-4fa8-8ae9-b877473b6441",
				Kind: UpdateDriver, Category: "Drivers", Size: 3 << 20, UserInput: true, Maker: "Lenovo", Model: "Fn-Tasten", Date: "2026-09-18"},
		}}
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (UpdateStatus{TriedAt: now, Error: "search_failed", Detail: "HRESULT 0x8024402C"}).Validate(); err != nil {
		t.Errorf("Fehlschlag ohne frühere Suche: %v", err)
	}
	for name, change := range map[string]func(*UpdateStatus){
		"ohne Zeit":          func(s *UpdateStatus) { s.TriedAt = time.Time{} },
		"Suche nach Versuch": func(s *UpdateStatus) { s.CheckedAt = now.Add(time.Second) },
		"zu viele":           func(s *UpdateStatus) { s.Updates = make([]PendingUpdate, MaxPendingUpdates+1) },
		"ohne ID":            func(s *UpdateStatus) { s.Updates[0].ID = " " },
		"KB mit Befehl":      func(s *UpdateStatus) { s.Updates[0].KBs = []string{"KB1; calc"} },
		"Zeilenumbruch":      func(s *UpdateStatus) { s.Updates[0].Title = "a\nb" },
		"Titel zu lang":      func(s *UpdateStatus) { s.Updates[0].Title = strings.Repeat("ä", MaxInventoryField+1) },
		"UpdateID kaputt":    func(s *UpdateStatus) { s.Updates[1].UpdateID = "0fa1201d' or 1=1" },
		"Art unbekannt":      func(s *UpdateStatus) { s.Updates[1].Kind = "alles" },
		"Datum kaputt":       func(s *UpdateStatus) { s.Updates[1].Date = "18.09.2026" },
		"Größe negativ":      func(s *UpdateStatus) { s.Updates[1].Size = -1 },
		"Detail zu lang":     func(s *UpdateStatus) { s.Detail = strings.Repeat("x", 301) },
	} {
		s := ok()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s angenommen", name)
		}
	}
}

func TestNeedsUser(t *testing.T) {
	for kind, want := range map[string]bool{"": true, UpdateOptional: true, UpdateDriver: false} {
		if got := (PendingUpdate{Kind: kind, UserInput: true}).NeedsUser(); got != want {
			t.Errorf("%q: %v", kind, got)
		}
	}
}

func TestExcludedUpdate(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	p := Policy{Exclusions: []Exclusion{
		{Kind: ExclusionKB, Target: "KB5072033", Source: SourceGlobal},
		{Kind: ExclusionKB, Target: "KB5070001", Source: SourcePC, Until: now},
	}}
	if ok, _ := p.ExcludedUpdate(PendingUpdate{KBs: []string{"KB1111111", "KB5072033"}}, now); !ok {
		t.Error("zweite KB-Nummer nicht geprüft")
	}
	if ok, _ := p.ExcludedUpdate(PendingUpdate{KBs: []string{"KB5070001"}}, now); ok {
		t.Error("abgelaufene Ausnahme gilt noch")
	}
}
