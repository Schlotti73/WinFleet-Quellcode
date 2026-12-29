package main

import (
	"context"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// storeWatch ist der Abstand, in dem der Dienst nach Änderungen anderer
// Prozesse schaut.
const storeWatch = 3 * time.Second

// watchStore weckt offene Seiten, wenn ein anderer Prozess die Datenbank
// geändert hat, etwa ein Befehl der Konsole. Der Dienst selbst meldet seine
// Änderungen sofort; ohne diesen Blick käme das andere erst mit dem Takt
// nach einer Minute.
func watchStore(ctx context.Context, st *store.Store, every time.Duration, publish func()) {
	last, err := st.ForeignVersion(ctx)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		v, verr := st.ForeignVersion(ctx)
		if verr != nil {
			continue
		}
		if err == nil && v != last {
			publish()
		}
		last, err = v, nil
	}
}
