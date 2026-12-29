package arp

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

var errStopped = errors.New("angehalten")

// FolderSize zählt die Dateigrößen in dir. Es öffnet keine Datei, folgt
// keiner Verknüpfung und verlässt dir auch dann nicht, wenn jemand während
// des Zählens einen Ordner gegen eine tauscht (os.Root).
func FolderSize(dir string, stop func() bool) (int64, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	var sum int64
	for todo := []string{"."}; len(todo) > 0; {
		d := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		f, err := root.Open(d)
		if err != nil {
			if d != "." && errors.Is(err, fs.ErrNotExist) {
				continue // inzwischen gelöscht
			}
			return 0, err
		}
		for {
			if stop != nil && stop() {
				f.Close()
				return 0, errStopped
			}
			list, err := f.ReadDir(1024)
			for _, e := range list {
				switch {
				case e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0:
				case e.IsDir():
					todo = append(todo, filepath.Join(d, e.Name()))
				default:
					if fi, err := e.Info(); err == nil {
						sum += fi.Size()
					}
				}
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				f.Close()
				return 0, err
			}
		}
		f.Close()
	}
	return sum, nil
}
