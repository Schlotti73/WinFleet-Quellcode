package wu

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Unveränderte Ausgabe von wu-scan.ps1 (2026-12-31): Treiber und Vorschau aus
// der erweiterten Suche erscheinen im Stand, installiert wird davon nichts.
func TestPendingRealExtras(t *testing.T) {
	var s ScanOut
	if err := json.Unmarshal(load(t, "scan-extras.json"), &s); err != nil {
		t.Fatal(err)
	}
	for _, d := range Filter(s.Updates, nil) {
		if d.Install {
			t.Errorf("%s würde automatisch installiert", d.Update.Title)
		}
	}
	list := Pending(s.Updates, nil)
	now := time.Now()
	if err := (protocol.UpdateStatus{TriedAt: now, CheckedAt: now, Updates: list}).Validate(); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, u := range list {
		kinds[u.Kind]++
		if u.UpdateID == "" {
			t.Errorf("%s ohne UpdateID", u.Title)
		}
		if u.Kind == protocol.UpdateDriver && (u.Maker == "" || u.Model == "" || u.Date == "" || !u.UserInput || u.NeedsUser()) {
			t.Errorf("Treiber: %+v", u)
		}
		if u.ID == "KB5143899" && u.Kind != protocol.UpdateOptional {
			t.Errorf("Vorschau: %+v", u)
		}
	}
	if kinds[protocol.UpdateDriver] != 3 || kinds[protocol.UpdateOptional] < 1 {
		t.Errorf("Arten: %v", kinds)
	}
}

// Ein optionales Update bleibt optional, auch wenn Microsoft es als
// Sicherheitsupdate oder Rollup einordnet und BrowseOnly nicht setzt.
func TestFilterOptionalDeployment(t *testing.T) {
	u := Update{UpdateID: "77777777-7777-7777-7777-777777777777", Title: "Vorschau", KBs: []string{"KB5070002"},
		Categories: []Category{{ID: CatSecurity, Name: "Security Updates", Type: "UpdateClassification"}}, Type: 1, DeploymentAction: 1}
	if d := Filter([]Update{u}, nil)[0]; !d.Install || u.Kind() != "" {
		t.Fatalf("normales Update: %+v, Art %q", d, u.Kind())
	}
	u.DeploymentAction = deployedOptional
	if d := Filter([]Update{u}, nil)[0]; d.Install || d.Result.Reason != ReasonOptional || u.Kind() != protocol.UpdateOptional {
		t.Errorf("optional: %+v, Art %q", d, u.Kind())
	}
	// Ein Treiber ohne Kategorie ist am Typ erkennbar.
	u.Type, u.DeploymentAction = typeDriver, 1
	if d := Filter([]Update{u}, nil)[0]; d.Install || d.Result.Reason != ReasonDriver || u.Kind() != protocol.UpdateDriver {
		t.Errorf("Treiber: %+v, Art %q", d, u.Kind())
	}
}

func TestPendingBadExtras(t *testing.T) {
	list := Pending([]Update{{UpdateID: "kaputt", Title: "Treiber", Type: typeDriver, DriverMaker: "a\nb",
		DriverModel: strings.Repeat("ä", 500), DriverDate: "gestern", MaxDownloadSize: 1e300}}, nil)
	now := time.Now()
	if err := (protocol.UpdateStatus{TriedAt: now, CheckedAt: now, Updates: list}).Validate(); err != nil {
		t.Error(err)
	}
	if u := list[0]; u.UpdateID != "" || u.Date != "" || u.Size != 0 || u.Kind != protocol.UpdateDriver {
		t.Errorf("%+v", u)
	}
}
