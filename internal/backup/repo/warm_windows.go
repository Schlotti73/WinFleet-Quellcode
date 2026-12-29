package repo

import (
	"context"
	"os"
)

// warm liest die Datei des Index einmal am Stück, damit sie im Dateicache
// von Windows liegt. Danach liest SQLite ihre Seiten einzeln und verstreut;
// ohne Cache, etwa nach dem Einschalten, dauert das bei 8 Millionen Chunks
// Minuten, am Stück wenige Sekunden. Fehler zählen nicht, es geht nur um die
// Zeit.
func (x *Index) warm(ctx context.Context) {
	f, err := os.Open(x.path)
	if err != nil {
		return
	}
	defer f.Close()
	buf := make([]byte, 4<<20)
	for ctx.Err() == nil {
		if _, err := f.Read(buf); err != nil {
			return
		}
	}
}
