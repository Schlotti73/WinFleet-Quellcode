package backuprepo

import (
	"errors"
	"path/filepath"

	"github.com/Schlotti73/WinFleet/internal/server/filelock"
)

// LockFile sperrt die Wartung über Prozessgrenzen hinweg: Dienst und
// Kommandozeile räumen nie gleichzeitig auf, prüfen nie gleichzeitig und
// bauen den Index nie gleichzeitig neu. maintMu deckt nur den eigenen
// Prozess ab.
const LockFile = "backup/maint.lock"

// ErrBusy: Ein anderer Prozess hält die Sperre.
var ErrBusy = errors.New("die Wartung des Repositorys läuft gerade in einem anderen Prozess, etwa im Dienst; später erneut versuchen")

// Lock nimmt die Sperre oder liefert sofort ErrBusy. Das System gibt sie
// frei, wenn der Prozess endet, auch nach einem Absturz.
func Lock(data string) (unlock func(), err error) {
	unlock, err = filelock.Try(filepath.Join(data, filepath.FromSlash(LockFile)))
	if errors.Is(err, filelock.ErrHeld) {
		return nil, ErrBusy
	}
	return unlock, err
}
