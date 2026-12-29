package backuprun

import (
	"context"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/notify"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Halted ist ein angehaltener Lauf, der auf die Freigabe wartet (I23).
type Halted struct {
	AgentID  string
	Hostname string
	RunID    string
	Since    time.Time // Ende des Laufs
	Limit    int64
}

// HaltedText ist die Meldung ohne Pfade, für Mail und Webinterface.
const HaltedText = "Sicherung angehalten: Höchstmenge je Lauf erreicht, Freigabe auf der PC-Seite nötig"

// FindHalted liefert je PC den angehaltenen Lauf ohne Freigabe, solange
// danach kein Stand kam. Gesperrte PCs zählen nicht (I19).
func FindHalted(ctx context.Context, st *store.Store) ([]Halted, error) {
	runs, err := st.HaltedBackups(ctx)
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]store.Agent{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	var out []Halted
	for _, r := range runs {
		a, ok := byID[r.AgentID]
		if !ok || a.Status == store.StatusRevoked {
			continue
		}
		out = append(out, Halted{AgentID: a.ID, Hostname: a.Hostname, RunID: r.ID, Since: r.EndedAt, Limit: r.LimitBytes})
	}
	return out, nil
}

// HaltedProblems sind die angehaltenen Läufe für die Mail (I15, I23).
func HaltedProblems(ctx context.Context, st *store.Store) ([]notify.Problem, error) {
	list, err := FindHalted(ctx, st)
	if err != nil {
		return nil, err
	}
	var out []notify.Problem
	for _, h := range list {
		out = append(out, notify.Problem{Key: "backup.halted:" + h.AgentID, Text: HaltedText, PC: h.Hostname})
	}
	return out, nil
}
