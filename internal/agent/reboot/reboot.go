// Package reboot ist die Neustart-Entscheidung des Agents (M6, E15).
//
//	Regel                 niemand angemeldet   jemand angemeldet
//	when_no_user          Neustart             ausstehend (Klick im Webinterface)
//	always_with_warning   Neustart             15 Minuten Vorwarnung, dann Neustart
//	never                 ausstehend           ausstehend
//
// Automatisch nur im Wartungsfenster. Ein zweiter Neustart im selben Lauf
// wartet immer auf das nächste Fenster, damit keine Schleife entsteht.
package reboot

import (
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Vorwarnzeit für angemeldete Nutzer und kurze Frist ohne Nutzer, damit der
// Agent sein Zwischenergebnis noch speichert.
const (
	WarnSeconds  = 15 * 60
	QuickSeconds = 60
)

// Gründe für einen ausstehenden Neustart.
const (
	ReasonUserLoggedOn  = "user_logged_on"
	ReasonOutsideWindow = "outside_window"
	ReasonRuleNever     = "rule_never"
	ReasonSecondReboot  = "second_reboot"
	ReasonNotSaved      = "state_not_saved"
	ReasonAborted       = "aborted"
	ReasonNotRebooted   = "not_rebooted"
	ReasonShutdownError = "shutdown_error"
)

// Action ist das Ergebnis der Entscheidung.
type Action struct {
	Reboot       bool
	DelaySeconds int
	Warn         bool
	Data         protocol.RebootData
}

// Decide wendet die Regel an. pending: Windows wartet auf einen Neustart.
func Decide(rule string, pending, inWindow, second bool, users int) Action {
	a := Action{Data: protocol.RebootData{Rule: rule}}
	pend := func(reason string) Action {
		a.Data.State, a.Data.Reason = protocol.RebootPendingState, reason
		return a
	}
	switch {
	case !pending:
		a.Data.State = protocol.RebootNotNeeded
		return a
	case second:
		return pend(ReasonSecondReboot)
	case !inWindow:
		return pend(ReasonOutsideWindow)
	}
	switch rule {
	case protocol.RebootNever:
		return pend(ReasonRuleNever)
	case protocol.RebootAlwaysWarn:
		a.Reboot, a.DelaySeconds = true, QuickSeconds
		if users > 0 {
			a.DelaySeconds, a.Warn = WarnSeconds, true
		}
	default: // when_no_user, auch bei unbekannter Regel die zurückhaltende
		if users > 0 {
			return pend(ReasonUserLoggedOn)
		}
		a.Reboot, a.DelaySeconds = true, QuickSeconds
	}
	a.Data.Warned = a.Warn
	return a
}

// ManualDelay ist die Frist für einen Neustart von Hand (system.reboot):
// Ein Klick wirkt immer und warnt angemeldete Nutzer 15 Minuten vorher.
func ManualDelay(requested, users int) int {
	if users > 0 && requested < WarnSeconds {
		return WarnSeconds
	}
	return max(requested, QuickSeconds)
}

// Rebooted meldet, ob seit before neu gestartet wurde. Die Startzeit
// schwankt um Sekunden; erst eine Minute Unterschied zählt.
func Rebooted(before, now time.Time) bool {
	return !before.IsZero() && now.Sub(before) > time.Minute
}
