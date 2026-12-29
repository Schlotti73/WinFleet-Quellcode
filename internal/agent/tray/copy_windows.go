package tray

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Das Symbol läuft nie aus der Datei des Dienstes: Eine laufende Datei lässt
// sich nicht ersetzen, und das hielte Agent-Update, Rücksprung und
// Deinstallieren auf. Es bekommt eine eigene Kopie. Ihr Name bleibt immer
// gleich, weil Windows sich am Pfad merkt, ob der Nutzer das Symbol
// angeheftet hat.
const (
	folderName = "symbol"
	fileName   = "winfleet-symbol.exe"
	oldSuffix  = ".alt"
	// Command ist der Befehl der Agent-Datei, der das Symbol zeigt.
	Command = "tray"
)

// Dir ist der Ordner der Kopie neben der Datei des Dienstes.
func Dir(serviceExe string) string { return filepath.Join(filepath.Dir(serviceExe), folderName) }

// ensureCopy legt die Kopie an, wenn sie fehlt oder abweicht, und liefert
// ihren Pfad. Läuft die alte noch, wird sie nur umbenannt und beim nächsten
// Mal gelöscht.
func ensureCopy(src, dir string) (string, error) {
	want, err := hashFile(src)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*"+oldSuffix))
	for _, p := range old {
		os.Remove(p)
	}
	dst := filepath.Join(dir, fileName)
	if have, err := hashFile(dst); err == nil && bytes.Equal(have, want) {
		return dst, nil
	}
	tmp := dst + ".neu"
	if err := copyFile(src, tmp); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Eine laufende Datei lässt sich umbenennen, aber nicht ersetzen.
		aside := fmt.Sprintf("%s.%d%s", dst, time.Now().UnixNano(), oldSuffix)
		if err := os.Rename(dst, aside); err != nil {
			os.Remove(tmp)
			return "", err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return "", err
		}
	}
	if have, err := hashFile(dst); err != nil || !bytes.Equal(have, want) {
		return "", fmt.Errorf("Kopie weicht ab: %v", err)
	}
	return dst, nil
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}

// Remove beendet alle Symbole, die aus dir laufen, und löscht den Ordner: beim
// Abschalten und beim Deinstallieren. Das MSI kennt den Ordner nicht.
func Remove(dir string) error {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var err error
	for i := range 10 {
		if i > 0 {
			time.Sleep(300 * time.Millisecond)
		}
		if kerr := killFrom(dir); kerr != nil {
			err = kerr
			continue
		}
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
	}
	return err
}

// killFrom beendet Prozesse, deren Datei in dir liegt. Der Name allein genügt
// nicht: So dürfte auch ein fremdes Programm heißen.
func killFrom(dir string) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	prefix := strings.ToLower(filepath.Clean(dir)) + `\`
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		// Der Prozessname kann nach dem Umbenennen der Datei der alte sein.
		if !strings.HasPrefix(strings.ToLower(windows.UTF16ToString(e.ExeFile[:])), "winfleet-symbol") {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, e.ProcessID)
		if err != nil {
			continue // gerade beendet
		}
		if strings.HasPrefix(strings.ToLower(imagePath(h)), prefix) && windows.TerminateProcess(h, 0) == nil {
			windows.WaitForSingleObject(h, 2000)
		}
		windows.CloseHandle(h)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return err
	}
	return nil
}

func imagePath(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
