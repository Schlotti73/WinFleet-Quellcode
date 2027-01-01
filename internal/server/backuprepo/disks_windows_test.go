package backuprepo

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReadRawDisks startet das echte Skript. Temperatur und Fehlerzahlen
// brauchen Adminrechte und fehlen hier oft; die Platte selbst nicht.
func TestReadRawDisks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Ordner mit 'Ümlaut'")
	must(t, os.Mkdir(dir, 0o700))
	raw, err := readRawDisks(context.Background(), []string{dir, `Q:\gibt es nicht`}, time.Now().Add(-DiskEventSpan))
	must(t, err)
	if d := raw.Disks[0]; d.Error != "" || d.Size <= 0 || d.Name == "" || len(d.Health) == 0 {
		t.Errorf("%+v", d)
	}
	if raw.Disks[1].Error == "" {
		t.Errorf("fehlendes Laufwerk ohne Fehler: %+v", raw.Disks[1])
	}
}
