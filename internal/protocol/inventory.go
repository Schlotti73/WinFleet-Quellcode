package protocol

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// PathInventory nimmt das Inventar eines Agents an (mTLS). Das Inventar ist
// kein Auftragsergebnis: Der Agent schickt es nach jedem Lauf und mindestens
// täglich von sich aus (E17), der Server behält nur den neuesten Stand.
const PathInventory = "/v1/inventory"

// Grenzen des Inventars.
const (
	MaxInventoryPackages = 5000
	MaxInventoryField    = 256 // Zeichen je Textfeld
	MaxInventoryBytes    = 4 << 20
)

// Inventory ist der Stand der von winget unter SYSTEM gesehenen Pakete.
type Inventory struct {
	CollectedAt time.Time          `json:"collected_at"`
	Packages    []InventoryPackage `json:"packages"`
}

// InventoryPackage ist ein installiertes Paket. Source ist "winget" für
// Pakete aus der Quelle winget; Einträge ohne Quelle (ARP, MSIX) haben eine
// leere Source und lassen sich nicht über winget aktualisieren. Ihre ID folgt
// keiner festen Form (etwa ARP\Machine\X64\{GUID}) und ist nur Anzeige.
type InventoryPackage struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Source           string `json:"source"`
	InstalledVersion string `json:"installed_version"`
	AvailableVersion string `json:"available_version,omitempty"`
	UpdateAvailable  bool   `json:"update_available"`
	// InstallerType ist der Installationstyp laut winget (msi, exe, msix,
	// …), leer wenn unbekannt. MSIX-Pakete kann winget als SYSTEM nicht
	// aktualisieren (VM-Probe M3).
	InstallerType string `json:"installer_type,omitempty"`

	// Ab 0.10.2, siehe Basic. Size ist die Größe in Byte, 0 ohne Angabe;
	// SizeFrom sagt, woher sie stammt, MeasuredAt den Tag der Messung (E39).
	Size       int64     `json:"size,omitempty"`
	SizeFrom   string    `json:"size_from,omitempty"`
	MeasuredAt time.Time `json:"measured_at,omitzero"`
	// Removal sagt bei Programmen, die nicht aus winget stammen, ob
	// software.remove sie entfernen kann: RemovalOK oder der Grund dagegen
	// (E40). Leer: unbekannt. Vor dem Entfernen prüft der Agent erneut.
	Removal string `json:"removal,omitempty"`
}

// Herkunft der Größe.
const (
	SizeInstaller = "installer" // EstimatedSize aus der Registry, laut Installer
	SizeMeasured  = "measured"  // Installationsordner gemessen (inventory.measure)
)

// MaxInventorySize begrenzt die Größe eines Programms; mehr ist ein Fehler.
const MaxInventorySize = 1 << 50

// Entfernbarkeit eines Programms, das nicht aus winget stammt (E40).
const (
	RemovalOK       = "ok"
	RemovalNoQuiet  = "no_quiet"  // weder MSI noch eigener stiller Befehl
	RemovalMSIX     = "msix"      // MSIX-Paket
	RemovalUser     = "user"      // nur für einen Nutzer installiert
	RemovalNoRemove = "no_remove" // NoRemove: vom Hersteller gesperrt
	RemovalSystem   = "system"    // SystemComponent
	RemovalAgent    = "agent"     // WinFleet selbst
	RemovalUnsafe   = "unsafe"    // normale Nutzer könnten den Deinstaller ändern
	RemovalBadID    = "bad_id"    // Kennung gekürzt oder mit Sonderzeichen
)

// Basic liefert das Inventar ohne die Felder ab 0.10.2. Ein älterer Server
// liest streng und lehnt sie ab; nach einem Rücksprung schickt der Agent
// deshalb diese Fassung. changed ist falsch, wenn es nichts wegzulassen gab.
func (inv Inventory) Basic() (out Inventory, changed bool) {
	out = Inventory{CollectedAt: inv.CollectedAt, Packages: make([]InventoryPackage, len(inv.Packages))}
	for i, p := range inv.Packages {
		b := p
		b.Size, b.SizeFrom, b.MeasuredAt, b.Removal = 0, "", time.Time{}, ""
		changed = changed || b != p
		out.Packages[i] = b
	}
	return out, changed
}

// InstallerMSIX ist der Installationstyp, den winget als SYSTEM nicht
// aktualisieren kann.
const InstallerMSIX = "msix"

// NotUpdatable meldet, ob winget das Paket als SYSTEM nicht aktualisieren
// kann, auch wenn es ein Update meldet.
func (p InventoryPackage) NotUpdatable() bool { return p.InstallerType == InstallerMSIX }

// SourceWinget ist die einzige Quelle, aus der WinFleet installiert (E17).
const SourceWinget = "winget"

// Validate prüft Form und Grenzen.
func (inv Inventory) Validate() error {
	if inv.CollectedAt.IsZero() {
		return errors.New("collected_at fehlt")
	}
	if len(inv.Packages) > MaxInventoryPackages {
		return fmt.Errorf("packages: mehr als %d", MaxInventoryPackages)
	}
	for i, p := range inv.Packages {
		if err := p.validate(); err != nil {
			return fmt.Errorf("packages[%d]: %w", i, err)
		}
	}
	return nil
}

func (p InventoryPackage) validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return errors.New("id leer")
	}
	for name, v := range map[string]string{"id": p.ID, "name": p.Name, "source": p.Source,
		"installed_version": p.InstalledVersion, "available_version": p.AvailableVersion, "installer_type": p.InstallerType} {
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > MaxInventoryField || !printable(v) {
			return fmt.Errorf("%s: zu lang, kein UTF-8 oder Steuerzeichen", name)
		}
	}
	if p.Size < 0 || p.Size > MaxInventorySize {
		return errors.New("size: außerhalb der Grenzen")
	}
	switch p.SizeFrom {
	case "":
		if p.Size != 0 {
			return errors.New("size_from fehlt")
		}
	case SizeInstaller, SizeMeasured:
	default:
		return fmt.Errorf("size_from: %q unbekannt", truncate(p.SizeFrom))
	}
	if p.MeasuredAt.IsZero() != (p.SizeFrom != SizeMeasured) {
		return errors.New("measured_at passt nicht zu size_from")
	}
	// Unbekannte Gründe sind erlaubt: Ein neuerer Agent darf mehr kennen.
	if p.Removal != "" && !reErrCode.MatchString(p.Removal) {
		return errors.New("removal: ungültiger Code")
	}
	// Die ID wird hier nicht gegen ValidPackageID geprüft: Das Inventar ist
	// nur Anzeige. Wer daraus einen Befehl baut, läuft durch NewCommand, und
	// der Agent upgradet nur zulässige IDs.
	return nil
}

// CleanField macht einen Text aus winget zu einem gültigen Inventarfeld:
// Steuerzeichen werden zu Leerzeichen, überlange Werte gekürzt. Der Agent
// nutzt das, damit ein seltsamer Anzeigename nicht das ganze Inventar
// unbrauchbar macht.
func CleanField(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxInventoryField {
		r := []rune(s)
		s = string(r[:MaxInventoryField-1]) + "…"
	}
	return s
}
