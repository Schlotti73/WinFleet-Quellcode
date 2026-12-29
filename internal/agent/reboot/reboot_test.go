package reboot

import (
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Alle drei Regeln mit und ohne angemeldeten Nutzer (Fertig-Kriterium M6),
// dazu außerhalb des Fensters und der zweite Neustart.
func TestDecide(t *testing.T) {
	cases := []struct {
		rule           string
		pending, inWin bool
		second         bool
		users          int
		reboot, warn   bool
		state, reason  string
	}{
		{protocol.RebootWhenNoUser, true, true, false, 0, true, false, "", ""},
		{protocol.RebootWhenNoUser, true, true, false, 1, false, false, protocol.RebootPendingState, ReasonUserLoggedOn},
		{protocol.RebootAlwaysWarn, true, true, false, 0, true, false, "", ""},
		{protocol.RebootAlwaysWarn, true, true, false, 2, true, true, "", ""},
		{protocol.RebootNever, true, true, false, 0, false, false, protocol.RebootPendingState, ReasonRuleNever},
		{protocol.RebootNever, true, true, false, 1, false, false, protocol.RebootPendingState, ReasonRuleNever},
		{protocol.RebootAlwaysWarn, true, false, false, 0, false, false, protocol.RebootPendingState, ReasonOutsideWindow},
		{protocol.RebootWhenNoUser, true, true, true, 0, false, false, protocol.RebootPendingState, ReasonSecondReboot},
		{protocol.RebootAlwaysWarn, false, true, false, 0, false, false, protocol.RebootNotNeeded, ""},
		{"unbekannt", true, true, false, 1, false, false, protocol.RebootPendingState, ReasonUserLoggedOn},
	}
	for _, c := range cases {
		a := Decide(c.rule, c.pending, c.inWin, c.second, c.users)
		if a.Reboot != c.reboot || a.Warn != c.warn || (!c.reboot && (a.Data.State != c.state || a.Data.Reason != c.reason)) {
			t.Errorf("%+v: %+v", c, a)
		}
		if a.Reboot && ((c.warn && a.DelaySeconds != WarnSeconds) || (!c.warn && a.DelaySeconds != QuickSeconds)) {
			t.Errorf("%+v: Frist %d", c, a.DelaySeconds)
		}
	}
}

func TestManualDelay(t *testing.T) {
	if ManualDelay(0, 1) != WarnSeconds || ManualDelay(0, 0) != QuickSeconds || ManualDelay(3600, 1) != 3600 {
		t.Error("Frist von Hand")
	}
}

func TestRebooted(t *testing.T) {
	b := time.Now().Add(-time.Hour)
	if Rebooted(b, b.Add(2*time.Second)) || !Rebooted(b, b.Add(10*time.Minute)) || Rebooted(time.Time{}, b) {
		t.Error("Rebooted")
	}
}

func TestPendingAndBootTime(t *testing.T) {
	p, err := Pending()
	if err != nil {
		t.Fatal(err)
	}
	bt := BootTime()
	if bt.After(time.Now()) || time.Since(bt) > 400*24*time.Hour {
		t.Errorf("Startzeit %v", bt)
	}
	t.Logf("Neustart ausstehend: %v, Start: %v", p, bt)
}
