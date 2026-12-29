package backuprepo

import (
	"errors"
	"os"
	"path/filepath"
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
	path := filepath.Join(data, filepath.FromSlash(LockFile))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return lockFile(path)
}
