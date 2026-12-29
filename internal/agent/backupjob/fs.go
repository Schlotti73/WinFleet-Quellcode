// Package backupjob ist der Sicherungslauf des Agents (B2): Dateien eines
// Snapshots durchgehen, Regeln und Ausschlüsse anwenden, chunken, mit den
// eigenen Chunks auf dem Server abgleichen, Fehlendes hochladen und den Stand
// mit dem Manifest abschließen.
//
// Der Agent hat keinen Schlüssel und kein Lesen (S7). Was er über frühere
// Stände weiß, steht nur in seiner lokalen Kopie des letzten Manifests (I22).
// Das Paket importiert deshalb nie internal/backup/repo.
package backupjob

import (
	"io"
	"strings"
)

// Dateiattribute und Kennungen von Reparse-Points, wie Windows sie liefert.
// Sie stehen hier ohne Build-Tag, damit die Regeln je Datei überall testbar
// sind.
const (
	AttrReadOnly       = 0x00000001
	AttrHidden         = 0x00000002
	AttrSystem         = 0x00000004
	AttrDirectory      = 0x00000010
	AttrArchive        = 0x00000020
	AttrSparse         = 0x00000200
	AttrReparsePoint   = 0x00000400
	AttrCompressed     = 0x00000800
	AttrOffline        = 0x00001000
	AttrEncrypted      = 0x00004000
	AttrRecallOnOpen   = 0x00040000
	AttrRecallOnAccess = 0x00400000

	TagMountPoint = 0xA0000003 // Junction oder Einhängepunkt
	TagSymlink    = 0xA000000C
	TagWOF        = 0x80000017 // komprimierte Datei (Windows Overlay Filter)
	TagDedup      = 0x80000013 // Datendeduplizierung von Windows Server
	// Cloud-Dateien (OneDrive und andere Anbieter): 0x9000001A, dazu
	// Varianten in den Bits 12 bis 15, etwa 0x9000601A.
	tagCloudMask  = 0xFFFF0FFF
	tagCloud      = 0x9000001A
	tagSurrogate  = 0x20000000 // Name-Surrogate-Bit: ein Verweis
	MarkerName    = ".winfleet-nobackup"
	RepoConfig    = "winfleet-repo.json" // Kennungsdatei eines Repositorys
	MaxMarkerSize = 4 << 10
)

// IsCloudTag meldet eine Cloud-Datei (IO_REPARSE_TAG_CLOUD_*).
func IsCloudTag(tag uint32) bool { return tag&tagCloudMask == tagCloud }

// Entry ist ein Eintrag beim Lesen eines Ordners.
type Entry struct {
	Name string
	// BadName ist gesetzt, wenn der Name kein gültiges UTF-16 ist (einzelne
	// Surrogates). Name enthält dann eine lesbare Ersatzform für den Bericht.
	BadName bool
	Attr    uint32
	Tag     uint32 // Kennung des Reparse-Points, nur mit AttrReparsePoint
	Size    int64
	ModTime int64  // Unix-Nanosekunden
	FileID  uint64 // Dateinummer auf dem Volume, 0 wenn unbekannt
}

// IsDir meldet einen Ordner.
func (e Entry) IsDir() bool { return e.Attr&AttrDirectory != 0 }

// FS liest einen Snapshot. Pfade sind vollständig, wie Join sie bildet.
type FS interface {
	// ReadDir liefert die Einträge eines Ordners ohne . und .., in
	// beliebiger Reihenfolge.
	ReadDir(path string) ([]Entry, error)
	// Open öffnet eine Datei zum Lesen, auf Windows mit Backup-Semantik.
	Open(path string) (io.ReadCloser, error)
	// Readlink liefert das Ziel einer Verknüpfung oder Junction.
	Readlink(path string) (string, error)
}

// Join hängt Teile an die Wurzel eines Volumes.
func Join(root string, comps ...string) string {
	root = strings.TrimRight(root, `\`)
	if len(comps) == 0 {
		return root + `\`
	}
	return root + `\` + strings.Join(comps, `\`)
}
