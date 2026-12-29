package protocol

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MinAgentSoftware ist die erste Agent-Version mit inventory.measure und
// software.remove (E39, E40). Ältere lehnen die Befehle ab, darum bietet der
// Server sie dort nicht an.
const MinAgentSoftware = "0.10.2"

// SoftwareRemoveParams nennen das Programm mit seiner Kennung aus dem
// Inventar, etwa ARP\Machine\X64\Git_is1.
type SoftwareRemoveParams struct {
	Entry string `json:"entry"`
}

// SplitSoftwareEntry zerlegt eine Kennung in Sicht der Registry (X64 oder
// X86) und Schlüssel unter Uninstall. ok ist falsch, wenn sie kein
// maschinenweites Programm nennt, der Schlüssel nicht genau einer ist oder
// das Inventar sie gekürzt hat.
func SplitSoftwareEntry(entry string) (view, key string, ok bool) {
	if !utf8.ValidString(entry) || utf8.RuneCountInString(entry) > MaxInventoryField {
		return "", "", false
	}
	for _, v := range []string{"X64", "X86"} {
		k, found := strings.CutPrefix(entry, `ARP\Machine\`+v+`\`)
		if !found {
			continue
		}
		if k == "" || strings.Contains(k, `\`) || strings.ContainsFunc(k, unicode.IsControl) ||
			strings.TrimSpace(k) != k || strings.HasSuffix(k, "…") || strings.ContainsRune(k, utf8.RuneError) {
			return "", "", false
		}
		return v, k, true
	}
	return "", "", false
}

func (p SoftwareRemoveParams) validate() error {
	if _, _, ok := SplitSoftwareEntry(p.Entry); !ok {
		return fmt.Errorf("entry: %q ist keine Kennung eines maschinenweiten Programms", truncate(p.Entry))
	}
	return nil
}

// Fehlercodes von software.remove.
const (
	ErrCodeNotRemovable = "not_removable" // gesperrt oder ohne stillen Deinstaller
	ErrCodeStillThere   = "still_there"   // Deinstaller beendet, Eintrag noch da
)

// SoftwareRemoveData ist Result.Data von software.remove.
type SoftwareRemoveData struct {
	Entry   string `json:"entry"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Removed: Der Eintrag ist aus der Registry verschwunden, nur das zählt
	// als Erfolg. ExitCode ist nur Anzeige.
	Removed  bool   `json:"removed"`
	ExitCode uint32 `json:"exit_code,omitempty"`
	// Reason ist einer der Gründe Removal…, wenn der Agent abgelehnt hat.
	Reason         string `json:"reason,omitempty"`
	RebootRequired bool   `json:"reboot_required,omitempty"`
}

// MeasureData ist Result.Data von inventory.measure.
type MeasureData struct {
	Measured int `json:"measured"` // jetzt gemessen
	// NoFolder zählt Programme ohne Angabe eines Installationsordners,
	// Skipped solche, deren Ordner nicht messbar ist (Laufwerk, Windows,
	// Program Files, von mehreren genannt, Verknüpfung, fehlt).
	NoFolder int  `json:"no_folder"`
	Skipped  int  `json:"skipped"`
	TimedOut bool `json:"timed_out,omitempty"` // Rest beim nächsten Mal
}
