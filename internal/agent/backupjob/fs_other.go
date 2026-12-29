//go:build !windows

package backupjob

import (
	"io"
	"os"
	"strings"
	"syscall"
)

// WinFS liest außerhalb von Windows über os, nur damit Paket und Tests
// auch dort bauen. Pfade mit \ werden in / umgesetzt.
type WinFS struct{}

func native(p string) string { return strings.ReplaceAll(p, `\`, "/") }

func (WinFS) ReadDir(path string) ([]Entry, error) {
	des, err := os.ReadDir(native(path))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, d := range des {
		fi, err := d.Info()
		if err != nil {
			continue
		}
		e := Entry{Name: d.Name(), Size: fi.Size(), ModTime: fi.ModTime().UnixNano()}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			e.FileID = st.Ino
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			e.Attr, e.Tag, e.Size = AttrReparsePoint, TagSymlink, 0
		case fi.IsDir():
			e.Attr, e.Size = AttrDirectory, 0
		}
		out = append(out, e)
	}
	return out, nil
}

func (WinFS) Open(path string) (io.ReadCloser, error) { return os.Open(native(path)) }

func (WinFS) Readlink(path string) (string, error) { return os.Readlink(native(path)) }

// ExposePlaceholders gibt es nur auf Windows.
func ExposePlaceholders() error { return nil }

// EnableBackupPrivilege gibt es nur auf Windows.
func EnableBackupPrivilege() error { return nil }
