//go:build windows

package backuprepo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

func TestVolumePath(t *testing.T) {
	dir := t.TempDir()
	g, rel, err := volumePath(dir)
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(dir)
	if !protocol.ValidVolumeGUID(g) || !strings.EqualFold(rel, real[2:]) {
		t.Fatalf("volumePath(%s) = %s, %s", dir, g, rel)
	}
	if _, root, err := volumePath(filepath.VolumeName(dir) + `\`); err != nil || root != `\` {
		t.Fatalf("Wurzel: %q %v", root, err)
	}
}

func TestOwnMarkers(t *testing.T) {
	data := t.TempDir()
	if err := EnsureMarker(data, MarkerData); err != nil {
		t.Fatal(err)
	}
	wfbak := t.TempDir() // ohne Markierung: fehlt
	ms, vols, problems := OwnMarkers(data, wfbak)
	if len(problems) != 0 || len(vols) != 0 || len(ms) != 1 || ms[0].Content != MarkerData {
		t.Fatalf("%+v %v %v", ms, vols, problems)
	}
	f := filepath.Join(data, MarkerName)
	if err := clearAttrs(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("geändert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ms, _, _ := OwnMarkers(data, ""); len(ms) != 0 {
		t.Fatalf("geänderte Markierung gemeldet: %+v", ms)
	}
}
