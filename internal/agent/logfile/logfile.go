// Package logfile ist das lokale, rotierende Log des Agents (E18).
//
// Es gibt die aktuelle Datei und genau eine ältere. Erreicht die aktuelle die
// halbe Grenze, ersetzt sie die ältere. Zusammen bleiben beide so immer unter
// der Grenze, und das Älteste fällt weg.
package logfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// DefaultLimit ist die Gesamtgrenze beider Dateien.
const DefaultLimit = 10 << 20

// Writer ist sicher für gleichzeitige Nutzung.
type Writer struct {
	mu    sync.Mutex
	path  string
	limit int64
	f     *os.File
	size  int64
}

// Open öffnet oder legt path an. limit ist die Gesamtgrenze in Byte.
func Open(path string, limit int64) (*Writer, error) {
	if limit < 1024 {
		return nil, fmt.Errorf("Log-Grenze %d zu klein", limit)
	}
	w := &Writer{path: path, limit: limit}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) open() error {
	if err := os.MkdirAll(filepath.Dir(w.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

// Old ist der Pfad der älteren Datei.
func (w *Writer) Old() string { return w.path + ".1" }

// Write schreibt einen Eintrag. Ein einzelner Eintrag über der halben Grenze
// wird gekürzt, damit die Grenze hart bleibt.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	half := w.limit / 2
	if int64(len(p)) > half {
		p = append(p[:half-32:half-32], []byte(" …[gekürzt]\n")...)
	}
	if w.size+int64(len(p)) > half {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	m, err := w.f.Write(p)
	w.size += int64(m)
	if err != nil {
		return m, err
	}
	return n, nil
}

func (w *Writer) rotate() error {
	if err := w.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(w.path, w.Old()); err != nil {
		// Ohne Umbenennen lieber kürzen als die Grenze reißen.
		if err := os.Truncate(w.path, 0); err != nil {
			return err
		}
	}
	return w.open()
}

// Close schließt die Datei.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}
