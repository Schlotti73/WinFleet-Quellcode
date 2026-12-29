package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPolicyValidate(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Windows = []Window{{Days: []int{2, 4}, Start: "19:00", Minutes: 240}}
	p.Exclusions = []Exclusion{{Kind: ExclusionPackage, Target: "Mozilla.Firefox", Reason: "ESR", Source: SourceGroup},
		{Kind: ExclusionKB, Target: "KB5070001", Source: SourcePC, Until: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)}}
	p.Version = p.Hash()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Über JSON bleibt die Version gleich.
	b, _ := json.Marshal(p)
	var q Policy
	if err := json.Unmarshal(b, &q); err != nil || q.Validate() != nil || q.Version != p.Version {
		t.Fatalf("Rundreise: %v %v", err, q.Validate())
	}
	bad := map[string]func(*Policy){
		"version":     func(p *Policy) { p.Version = "falsch" },
		"tag":         func(p *Policy) { p.Windows[0].Days = []int{7} },
		"doppelt":     func(p *Policy) { p.Windows[0].Days = []int{1, 1} },
		"uhrzeit":     func(p *Policy) { p.Windows[0].Start = "24:00" },
		"kurz":        func(p *Policy) { p.Windows[0].Minutes = 10 },
		"regel":       func(p *Policy) { p.Reboot = "sofort" },
		"teil":        func(p *Policy) { p.Parts = []Part{"cmd"} },
		"paket":       func(p *Policy) { p.Exclusions[0].Target = "x; calc" },
		"kb":          func(p *Policy) { p.Exclusions[1].Target = "5070001" },
		"herkunft":    func(p *Policy) { p.Exclusions[0].Source = "server" },
		"grund":       func(p *Policy) { p.Exclusions[0].Reason = "a\nb" },
		"verschieben": func(p *Policy) { p.MaxDeferrals = 50 },
	}
	for name, f := range bad {
		c := p
		c.Windows = append([]Window(nil), p.Windows...)
		c.Windows[0].Days = append([]int(nil), p.Windows[0].Days...)
		c.Exclusions = append([]Exclusion(nil), p.Exclusions...)
		f(&c)
		if name != "version" {
			c.Version = c.Hash()
		}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
}

func TestPolicyExcluded(t *testing.T) {
	p := DefaultPolicy()
	until := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p.Exclusions = []Exclusion{{Kind: ExclusionPackage, Target: "Mozilla.Firefox", Source: SourceGlobal, Reason: "ESR"},
		{Kind: ExclusionKB, Target: "KB5070001", Source: SourcePC, Until: until}}
	now := until.Add(-time.Hour)
	if ok, e := p.Excluded(ExclusionPackage, "mozilla.firefox", now); !ok || !strings.Contains(e.Describe(), "ESR") {
		t.Error("Paket nicht ausgenommen")
	}
	if ok, _ := p.Excluded(ExclusionKB, "KB5070001", now); !ok {
		t.Error("KB nicht ausgenommen")
	}
	if ok, _ := p.Excluded(ExclusionKB, "KB5070001", until); ok {
		t.Error("abgelaufene Ausnahme gilt")
	}
	if kbs := p.ExcludedKBs(now); len(kbs) != 1 || kbs[0] != "KB5070001" {
		t.Errorf("%v", kbs)
	}
	if kbs := p.ExcludedKBs(until); len(kbs) != 0 {
		t.Errorf("abgelaufen: %v", kbs)
	}
}

func TestResultTrigger(t *testing.T) {
	r := Result{CommandID: NewID(), Status: AckDone, Trigger: TriggerSchedule}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Trigger = "cron"
	if r.Validate() == nil {
		t.Error("unbekannter Auslöser angenommen")
	}
}
