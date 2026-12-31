// Package filelock sperrt über Prozessgrenzen hinweg: Dienst, Menü und
// Kommandozeile arbeiten im selben Datenordner. Das System gibt eine Sperre
// frei, wenn der Prozess endet, auch nach einem Absturz.
package filelock

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrHeld: Ein anderer hält die Sperre.
var ErrHeld = errors.New("gesperrt")

// Try nimmt die Sperre auf path oder liefert sofort ErrHeld. Die leere Datei
// bleibt nach dem Freigeben liegen.
func Try(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return lockFile(path)
}
