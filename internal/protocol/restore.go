package protocol

import "encoding/json"

// Datenweg für backup.restore (S7, S8, ergänzt 2026-12-23): die einzige
// Stelle, an der ein Agent vom Server liest. Beide Pfade gelten nur, solange
// ein Auftrag backup.restore dieses PCs läuft, und nur für den Eintrag, den
// der Auftrag nennt:
//
//	GET PathBackupRestore/{auftrag}/list          Teil des Manifests
//	GET PathBackupRestore/{auftrag}/chunk/{hash}  ein Chunk daraus, Klartext
//
// Die Liste hat das Format des Manifests (internal/backup/manifest): die
// Ordner bis zum Eintrag, der Eintrag und alles darunter, mit den IDs des
// Stands. Der Agent prüft jeden Chunk selbst gegen seinen Hash. Das Ende
// meldet das Ergebnis des Auftrags; danach liest der Agent nichts mehr.
const PathBackupRestore = "/v1/backup/restore"

// RestoreListPath ist der Pfad der Liste eines Auftrags.
func RestoreListPath(job string) string { return PathBackupRestore + "/" + job + "/list" }

// RestoreChunkPath ist der Pfad eines Chunks.
func RestoreChunkPath(job, hash string) string {
	return PathBackupRestore + "/" + job + "/chunk/" + hash
}

// RestoreListContentType: JSON Lines wie das Manifest.
const RestoreListContentType = "application/x-ndjson"

// Fehlercodes von backup.restore.
const (
	ErrCodeRestoreJob        = "unknown_restore"     // kein laufender Auftrag dieses PCs
	ErrCodeRestoreGone       = "snapshot_gone"       // Stand oder Eintrag gibt es nicht mehr
	ErrCodeRestoreChunk      = "chunk_unavailable"   // Chunk nicht in der Liste oder nicht lesbar
	ErrCodeRestoreNotAllowed = "restore_not_allowed" // kein gültiger Vermerk aus restore-allow
	ErrCodeRestoreIncomplete = "restore_incomplete"  // fertig, aber nicht alles zurückgeschrieben
)

// MaxRestoreNames begrenzt jede Liste von Namen in RestoreData; die Zahlen
// daneben sind immer vollständig.
const MaxRestoreNames = 200

// RestoreData sind die Daten im Ergebnis von backup.restore.
type RestoreData struct {
	Folder   string `json:"folder"` // Ziel auf dem PC, im Modus original für alles, was nicht an den alten Ort kam
	Original bool   `json:"original,omitempty"`
	Dirs     int64  `json:"dirs"`  // neu angelegt
	Files    int64  `json:"files"` // geschrieben
	Bytes    int64  `json:"bytes"`
	Loaded   int64  `json:"loaded"`   // davon vom Server geladen
	Existing int64  `json:"existing"` // schon mit gleichem Inhalt da

	SkippedCount int64    `json:"skipped_count"` // Verknüpfungen, nicht angelegt
	Skipped      []string `json:"skipped,omitempty"`
	RenamedCount int64    `json:"renamed_count"` // Namen, die unter Windows nicht gehen
	Renamed      []string `json:"renamed,omitempty"`
	// Nur im Modus original: nach Folder statt an den alten Ort, und
	// absichtlich gar nicht zurückgeschrieben (AppData, Registry).
	AsideCount   int64    `json:"aside_count,omitempty"`
	Aside        []string `json:"aside,omitempty"`
	OmittedCount int64    `json:"omitted_count,omitempty"`
	Omitted      []string `json:"omitted,omitempty"`
	FailedCount  int64    `json:"failed_count"` // nicht zurückgeschrieben
	Failed       []string `json:"failed,omitempty"`
}

// JSON liefert die Daten für Result.Data.
func (d RestoreData) JSON() json.RawMessage {
	b, _ := json.Marshal(d) // nur Zahlen und Text
	return b
}
