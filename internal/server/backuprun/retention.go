package backuprun

import (
	"context"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/retention"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// RetentionRules liefert die Regeln der Aufbewahrung (S10), für das
// Aufräumen im Dienst und auf der Kommandozeile: die Regel je PC aus seinen
// Einstellungen (PC vor Gruppe vor global), für gelöschte PCs die globale,
// und die dauerhaft behaltenen Stände.
func RetentionRules(ctx context.Context, st *store.Store) (backuprepo.Rules, error) {
	d, err := policy.Load(ctx, st)
	if err != nil {
		return backuprepo.Rules{}, err
	}
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return backuprepo.Rules{}, err
	}
	kept, err := st.KeptSnapshots(ctx, "")
	if err != nil {
		return backuprepo.Rules{}, err
	}
	keep := map[string]bool{}
	for _, k := range kept {
		keep[k.Snapshot] = true
	}
	rules := map[string]retention.Rule{}
	for _, a := range agents {
		rules[a.ID] = d.BackupFor(a).Retention
	}
	global := policy.ResolveBackup(policy.Target{}, d.Settings, policy.BackupExtra{}).Retention
	return backuprepo.Rules{
		Rule: func(pc backup.ID) retention.Rule {
			if r, ok := rules[pc.String()]; ok {
				return r
			}
			return global
		},
		Keep: func(snap backup.ID) bool { return keep[snap.String()] },
	}, nil
}
