package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
)

func writeDisks(t *testing.T, data, disks string) {
	t.Helper()
	path := filepath.Join(data, filepath.FromSlash(backuprepo.DisksFile))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"at":"2026-12-31T11:00:00Z","disks":[`+disks+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStorageDisks: Die Seite Speicher zeigt die Festplatten auch ohne
// Repository, die Übersicht warnt vor einer kranken (E49).
func TestStorageDisks(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	e.srv.Data = t.TempDir()
	if body := e.do("GET", "/speicher", nil).Body.String(); strings.Contains(body, `id="platten"`) {
		t.Fatal("Festplatten ohne Prüfung")
	}
	recent := e.now.Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	writeDisks(t, e.srv.Data,
		`{"id":"a1","name":"Alt <b>","size":2000398934016,"bus":"USB","uses":["Datensicherung"],"paths":["F:\\x"],"health":"defekt","temperature":32,"hours":13631,"read_errors":0},
		 {"id":"b2","name":"Kabel","uses":["zweite Kopie"],"paths":["G:\\x"],"health":"ok","retries":13,"retries_week":13,"last_retry":"`+recent+`"},
		 {"id":"c3","name":"Gut","uses":["Server"],"paths":["C:\\x"],"health":"ok","wear":4}`)
	body := e.do("GET", "/speicher", nil).Body.String()
	for _, want := range []string{"Alt &lt;b&gt;", "Datensicherung · 2,0 TB · USB", "32 °C", "13.631", "bald ersetzen", "auffällig", "in Ordnung", "13 wiederholt, zuletzt", "4 % verbraucht", "Noch kein Repository eingerichtet"} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite ohne %q", want)
		}
	}
	home := e.do("GET", "/", nil).Body.String()
	for _, want := range []string{"Festplatte Alt &lt;b&gt; (Datensicherung): Windows meldet", "Festplatte Kabel (zweite Kopie): Windows musste in 7 Tagen 13 Zugriffe wiederholen"} {
		if !strings.Contains(home, want) {
			t.Errorf("Übersicht ohne %q", want)
		}
	}
	if t.Failed() {
		t.Log(body)
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 13631: "13.631", 1234567: "1.234.567", -1234: "-1.234", -123: "-123"} {
		if got := thousands(n); got != want {
			t.Errorf("%d: %q statt %q", n, got, want)
		}
	}
}
