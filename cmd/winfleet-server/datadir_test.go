package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/server/ca"
)

// Kein Befehl darf in einem falschen Ordner still einen Datenordner anlegen
// (VM-Probe 0.10.11: token und fingerprint ohne -data).
func TestCommandsNeedDataDir(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	f := filepath.Join(t.TempDir(), "wert.json")
	if err := os.WriteFile(f, []byte(`"vorschau"`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		run  func([]string) error
		sub  string
		args []string
	}{
		{"fingerprint", fingerprint, "", nil},
		{"token", token, "", nil},
		{"agents", agents, "", nil},
		{"revoke", revoke, "", []string{id}},
		{"delete", deleteAgent, "", []string{"-yes", id}},
		{"send", send, "", []string{id, "inventory.get"}},
		{"job", job, "", []string{id}},
		{"inventory", inventoryCmd, "", []string{id}},
		{"invite", invite, "", nil},
		{"audit", auditLog, "", nil},
		{"setting", settingCmd, "", []string{"-key", "update.channel", "-value-file", f}},
		{"exclusions", exclusionsCmd, "", nil},
		{"runs", runsCmd, "", nil},
		{"defender", defenderCmd, "", []string{id}},
		{"policy", policyCmd, "", []string{id}},
		{"reinstall-flag", reinstallCmd, "", nil},
		{"alerts", alertsCmd, "", nil},
		{"releases", releasesCmd, "", nil},
		{"release import", releaseCmd, "import", []string{t.TempDir()}},
		{"release approve", releaseCmd, "approve", []string{"1.0.0"}},
		{"release cleanup", releaseCmd, "cleanup", nil},
		{"update", updateCmd, "", []string{"1.0.0", id}},
		{"paket suchen", paketCmd, "suchen", nil},
		{"paket status", paketCmd, "status", nil},
		{"paket install", paketCmd, "install", nil},
		{"paket zurueck", paketCmd, "zurueck", nil},
		{"user list", userCmd, "list", nil},
		{"backup", backupCmd, "", []string{"-out", filepath.Join(t.TempDir(), "x.wfbak")}},
		{"backup-passphrase", backupPassCmd, "", nil},
		{"backup-schedule", scheduleCmd, "", nil},
		{"backup-repo status", backupRepoCmd, "status", nil},
		{"backup-repo cleanup", backupRepoCmd, "cleanup", nil},
		{"backup-repo check", backupRepoCmd, "check", nil},
		{"backup-runs", backupRunsCmd, "", []string{"-agent", id}},
		{"backup-marker list", backupMarkerCmd, "list", nil},
		{"backup-source show", backupSourceCmd, "show", []string{"-agent", id}},
		{"notify-mail", notifyCmd, "", nil},
		{"notify-mail off", notifyCmd, "off", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := filepath.Join(t.TempDir(), "data")
			var args []string
			if c.sub != "" {
				args = append(args, c.sub)
			}
			err := c.run(append(append(args, "-data", data), c.args...))
			if err == nil || !strings.Contains(err.Error(), "kein Datenordner") || !strings.Contains(err.Error(), data) {
				t.Errorf("Meldung: %v", err)
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Errorf("Ordner angelegt (%v)", err)
			}
		})
	}
}

func TestCheckDataDir(t *testing.T) {
	data := t.TempDir()
	if _, err := ca.LoadOrCreate(filepath.Join(data, "ca")); err != nil {
		t.Fatal(err)
	}
	// CA da, Datenbank fehlt: nichts anlegen.
	if _, err := openStore(data); err == nil || !strings.Contains(err.Error(), "winfleet.db fehlt") {
		t.Fatalf("ohne Datenbank: %v", err)
	}
	if fileExists(filepath.Join(data, "winfleet.db")) {
		t.Fatal("Datenbank angelegt")
	}
	st, err := createStore(data)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = openStore(data); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := loadCA(data); err != nil {
		t.Fatal(err)
	}
	// Die Datenbank aus der Zeit als winupd zählt mit.
	if err := os.Rename(filepath.Join(data, "winfleet.db"), filepath.Join(data, "winupd.db")); err != nil {
		t.Fatal(err)
	}
	if st, err = openStore(data); err != nil {
		t.Fatalf("alte Datenbank: %v", err)
	}
	st.Close()
}
