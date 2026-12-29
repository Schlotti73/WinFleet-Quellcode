// Package vss erstellt VSS-Snapshots der Volumes für den Sicherungslauf (B2).
//
// Der Agent ist Requestor über IVssBackupComponents, ohne cgo: Die Methoden
// werden über ihre Position in der Vtable aufgerufen (Reihenfolge aus
// vsbackup.h, geprüft gegen mingw-w64). Die Writer nehmen teil (VSS_CTX_BACKUP,
// Sicherung als Kopie, damit Programme wie SQL oder Exchange ihre Logs nicht
// kürzen). Ohne Auswahl von Komponenten, außer auf einem Hyper-V-Host
// (components.go).
package vss

import (
	"fmt"
	"time"
)

// Volume ist ein Volume des PCs.
type Volume struct {
	Name  string   // \\?\Volume{guid}\
	GUID  string   // Kleinbuchstaben ohne Klammern
	Label string   // erster Laufwerksbuchstabe, etwa "C:", sonst leer
	Paths []string // Einhängepunkte, etwa C:\ oder D:\Daten\
	FS    string   // Dateisystem, etwa NTFS
}

// Snapshot ist der Snapshot eines Volumes.
type Snapshot struct {
	Volume Volume
	// Device ist der Pfad zum Lesen, etwa
	// \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12.
	Device string
}

// Writer ist der Zustand eines Writers nach dem Snapshot.
type Writer struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	State   string `json:"state"`
	Failure string `json:"failure,omitempty"` // HRESULT als 0x…, leer ohne Fehler
}

// Failed meldet einen Writer, der nicht sauber teilgenommen hat.
func (w Writer) Failed() bool {
	return w.Failure != "" || (w.State != "stable" && w.State != "waiting_for_backup_complete")
}

// Set ist ein Satz von Snapshots, die zusammen entstanden sind.
type Set struct {
	ID        string
	Created   time.Time
	Snapshots []Snapshot
	Writers   []Writer
	// Selected sind die VMs, die der Hyper-V-Writer im Satz gesichert hat,
	// nach ID in Kleinbuchstaben; der Wert ist die Bezeichnung des Writers,
	// nur für das Log.
	Selected map[string]string
	// HyperVWriter: Der Hyper-V-Writer war da.
	HyperVWriter bool
	close        func(succeeded bool) error
}

// Close meldet den Writern das Ende (BackupComplete) und löscht die
// Snapshots. Ein Set ohne Close verschwindet spätestens, wenn der Prozess
// endet (VSS_CTX_BACKUP ohne Persistenz).
func (s *Set) Close(succeeded bool) error {
	if s == nil || s.close == nil {
		return nil
	}
	f := s.close
	s.close = nil
	return f(succeeded)
}

var writerStates = []string{"unknown", "stable", "waiting_for_freeze", "waiting_for_thaw", "waiting_for_post_snapshot",
	"waiting_for_backup_complete", "failed_at_identify", "failed_at_prepare_backup", "failed_at_prepare_snapshot",
	"failed_at_freeze", "failed_at_thaw", "failed_at_post_snapshot", "failed_at_backup_complete",
	"failed_at_pre_restore", "failed_at_post_restore", "failed_at_backupshutdown"}

func stateName(s uint32) string {
	if int(s) < len(writerStates) {
		return writerStates[s]
	}
	return fmt.Sprintf("state_%d", s)
}

// Error ist ein Fehler von VSS mit seinem HRESULT.
type Error struct {
	Op string
	HR uint32
}

func (e *Error) Error() string {
	msg := ""
	switch e.HR {
	case 0x80042316:
		msg = ": ein anderer Snapshot wird gerade erstellt"
	case 0x80042317:
		msg = ": Höchstzahl an Snapshots erreicht"
	case 0x8004231F:
		msg = ": zu wenig Platz für den Snapshot"
	case 0x8004230C:
		msg = ": Volume wird nicht unterstützt"
	case 0x80042306:
		msg = ": Anbieter hat abgelehnt"
	case 0x80070005:
		msg = ": Zugriff verweigert (nicht als SYSTEM oder Administrator)"
	}
	return fmt.Sprintf("VSS %s: 0x%08X%s", e.Op, e.HR, msg)
}

// Busy meldet, dass gerade ein anderer Snapshot entsteht; später erneut
// versuchen.
func (e *Error) Busy() bool { return e.HR == 0x80042316 }

// Eligible meldet ein Volume für die Sicherung: NTFS (S5) und eingehängt.
// Volumes ohne Laufwerksbuchstaben und ohne Ordner, etwa die
// Wiederherstellungspartition, sichert der Agent nicht; der Bericht nennt
// sie.
func (v Volume) Eligible() bool { return v.FS == "NTFS" && len(v.Paths) > 0 }

// NewSet baut einen Satz aus schon erstellten Snapshots, etwa für Tests mit
// einem Ordner statt eines Snapshots. close darf nil sein.
func NewSet(id string, created time.Time, snaps []Snapshot, writers []Writer, close func(succeeded bool) error) *Set {
	return &Set{ID: id, Created: created, Snapshots: snaps, Writers: writers, close: close}
}
