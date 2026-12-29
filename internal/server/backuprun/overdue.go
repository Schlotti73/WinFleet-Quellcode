package backuprun

import (
	"context"
	"fmt"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// TrackActive hält fest, seit wann die Sicherung je PC aktiv ist
// (backup_active). Die Wartung ruft es bei jedem Blick auf; „Sicherung
// überfällig“ zählt erst ab diesem Zeitpunkt.
func TrackActive(ctx context.Context, st *store.Store, now time.Time) error {
	d, err := policy.Load(ctx, st)
	if err != nil {
		return err
	}
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return err
	}
	var ids []string
	for _, a := range agents {
		if a.Status != store.StatusRevoked && d.BackupFor(a).Active() {
			ids = append(ids, a.ID)
		}
	}
	return st.SetBackupActive(ctx, ids, now)
}

// Overdue ist ein PC ohne gültigen Stand seit mehr als OverdueDays (I15).
type Overdue struct {
	AgentID  string
	Hostname string
	// Since: seit hier fehlt ein Stand (letzter Stand, Beginn der
	// Sicherung oder bei der ersten Sicherung der letzte Fortschritt).
	Since time.Time
	// First: noch nie ein Stand; die erste Sicherung kommt nicht voran.
	First bool
}

// Text ist die Meldung ohne Pfade, für Mail und Webinterface.
func (o Overdue) Text(now time.Time) string {
	days := int(now.Sub(o.Since).Hours() / 24)
	if o.First {
		return fmt.Sprintf("Erste Sicherung kommt seit %d Tagen nicht voran", days)
	}
	return fmt.Sprintf("Sicherung überfällig: seit %d Tagen kein gültiger Stand", days)
}

// FindOverdue liefert die überfälligen PCs. Ausgeschaltete PCs zählen mit,
// gesperrte nicht: Von ihnen kommt nichts mehr (I19). Die erste Sicherung
// darf über mehrere Fenster gehen; sie gilt erst als überfällig, wenn so
// lange nichts mehr hinzugekommen ist (I17).
func FindOverdue(ctx context.Context, st *store.Store, now time.Time) ([]Overdue, error) {
	d, err := policy.Load(ctx, st)
	if err != nil {
		return nil, err
	}
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	acts, err := st.BackupActivities(ctx)
	if err != nil {
		return nil, err
	}
	var out []Overdue
	for _, a := range agents {
		if a.Status == store.StatusRevoked {
			continue
		}
		e := d.BackupFor(a)
		act, ok := acts[a.ID]
		if !e.Active() || !ok || act.Since.IsZero() {
			continue
		}
		o := Overdue{AgentID: a.ID, Hostname: a.Hostname, Since: act.Since}
		ref := act.LastDone
		if ref.IsZero() {
			o.First, ref = true, act.LastProgress
		}
		if ref.After(o.Since) {
			o.Since = ref
		}
		if now.Sub(o.Since) >= time.Duration(e.OverdueDays)*24*time.Hour {
			out = append(out, o)
		}
	}
	return out, nil
}

// OverdueProblems macht aus FindOverdue Befunde für die Mail (I15).
func OverdueProblems(ctx context.Context, st *store.Store, now time.Time) ([]notify.Problem, error) {
	list, err := FindOverdue(ctx, st, now)
	if err != nil {
		return nil, err
	}
	out := make([]notify.Problem, 0, len(list))
	for _, o := range list {
		name := o.Hostname
		if name == "" {
			name = "PC " + o.AgentID
		}
		// Der Schlüssel enthält nicht die Tage: Sonst käme täglich eine neue
		// Mail für dasselbe Problem.
		out = append(out, notify.Problem{Key: "backup.overdue:" + o.AgentID, Text: o.Text(now), PC: name})
	}
	return out, nil
}
