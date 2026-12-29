package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDefenderActive(t *testing.T) {
	on := DefenderStatus{Present: true, AntivirusEnabled: true, Mode: "Normal"}
	cases := []struct {
		name string
		d    DefenderStatus
		want bool
	}{
		{"aktiv", on, true},
		{"ohne Modus", DefenderStatus{Present: true, AntivirusEnabled: true}, true},
		{"passiv", DefenderStatus{Present: true, AntivirusEnabled: true, Mode: "Passive Mode"}, false},
		{"EDR-Blockmodus", DefenderStatus{Present: true, AntivirusEnabled: true, Mode: "EDR Block Mode"}, false},
		{"Virenschutz aus", DefenderStatus{Present: true, Mode: "Normal"}, false},
		{"nicht vorhanden", DefenderStatus{}, false},
	}
	for _, c := range cases {
		if got := c.d.Active(); got != c.want {
			t.Errorf("%s: %v, erwartet %v", c.name, got, c.want)
		}
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	if age := (DefenderStatus{SignatureUpdated: now.Add(-30 * time.Hour)}).SignatureAge(now); age != 30*time.Hour {
		t.Errorf("Alter %v", age)
	}
	if age := (DefenderStatus{}).SignatureAge(now); age != 0 {
		t.Errorf("Alter ohne Zeitpunkt %v", age)
	}
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		d    DefenderStatus
		want bool
	}{
		"jünger":         {DefenderStatus{SignatureUpdated: now.Add(-23 * time.Hour)}, false},
		"genau ein Tag":  {DefenderStatus{SignatureUpdated: now.Add(-day)}, true},
		"älter":          {DefenderStatus{SignatureUpdated: now.Add(-30 * time.Hour)}, true},
		"ohne Zeitpunkt": {DefenderStatus{}, true},
	} {
		if got := c.d.SignatureOlder(now, day); got != c.want {
			t.Errorf("%s: %v, erwartet %v", name, got, c.want)
		}
	}
}

func TestHeartbeatDefender(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	base := Heartbeat{Hostname: "PC-01", Version: "0.8.0",
		OS: OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}
	ok := base
	ok.Defender = &DefenderStatus{CheckedAt: now, Present: true, Mode: "Normal", AntivirusEnabled: true, RealTime: true,
		SignatureVersion: "1.467.23.0", SignatureUpdated: now.Add(-7 * time.Hour), ProductVersion: "4.18.26100.4",
		UpdateError: "0x80240438 keine Verbindung"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("gültiger Stand: %v", err)
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("ohne Defender: %v", err)
	}
	for name, mod := range map[string]func(*DefenderStatus){
		"ohne Zeitpunkt":     func(d *DefenderStatus) { d.CheckedAt = time.Time{} },
		"Zeilenumbruch":      func(d *DefenderStatus) { d.Mode = "Normal\n<script>" },
		"Steuerzeichen":      func(d *DefenderStatus) { d.SignatureVersion = "1.2\x07" },
		"Überlänge":          func(d *DefenderStatus) { d.ProductVersion = strings.Repeat("9", 65) },
		"Fehler überlang":    func(d *DefenderStatus) { d.UpdateError = strings.Repeat("x", 501) },
		"kein UTF-8":         func(d *DefenderStatus) { d.Mode = "\xff" },
		"Fehler mit Umbruch": func(d *DefenderStatus) { d.UpdateError = "a\r\nb" },
	} {
		h := ok
		d := *ok.Defender
		mod(&d)
		h.Defender = &d
		if err := h.Validate(); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	// Älterer Agent ohne Feld; das Feld fehlt dann auch in der Ausgabe.
	b, _ := json.Marshal(base)
	if strings.Contains(string(b), "defender") {
		t.Errorf("leeres Feld gesendet: %s", b)
	}
}
