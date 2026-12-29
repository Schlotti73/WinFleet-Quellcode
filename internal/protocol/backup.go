package protocol

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// Upload-Weg der Datensicherung (S7): eigene Pfade auf dem mTLS-Port,
// getrennt vom Befehlskanal. Mit dem Agent-Zertifikat geht nur Anhängen:
// Lauf beginnen, Hashes abgleichen, Packs hochladen, Stand mit dem Manifest
// abschließen, Lauf beenden. Auflisten und Löschen gibt es nicht, auch nicht
// für die eigenen Stände; Lesen geht nur für einen laufenden Auftrag
// backup.restore (restore.go).
//
// Ein Agent ohne aktive Sicherungs-Policy meldet sich hier nicht; der Server
// weist ihn ab (backup_off). Ein Server vor B2 kennt die Pfade nicht und
// antwortet 404 not_found.
const (
	PathBackupBegin = "/v1/backup/begin"
	// PathBackupRuns + "/{run}/have|pack|commit|end|progress"
	PathBackupRuns = "/v1/backup/runs"
)

// BackupRunPath liefert den Pfad eines Schritts im Lauf run.
func BackupRunPath(run, step string) string { return PathBackupRuns + "/" + run + "/" + step }

// Schritte eines Laufs.
const (
	BackupStepHave   = "have"
	BackupStepPack   = "pack"
	BackupStepCommit = "commit"
	BackupStepEnd    = "end"
)

// Grenzen des Upload-Wegs.
const (
	// MaxBackupHave: Hashes je Abgleich.
	MaxBackupHave = 4096
	// MaxBackupPackBytes: Nutzdaten je hochgeladenem Pack. Der Server legt
	// sie in eigene Packs von etwa 16 MiB.
	MaxBackupPackBytes = 16 << 20
	// MaxBackupPackChunks: Chunks je hochgeladenem Pack.
	MaxBackupPackChunks = 4096
	// MaxBackupChunk ist die größte Chunk-Größe (chunker.MaxSize).
	MaxBackupChunk = 2 << 20
	// MaxBackupManifest: Chunks des Manifests (bei Ø 512 KiB etwa 20 GB
	// Manifest, also weit mehr als ein PC braucht).
	MaxBackupManifest = 40_000
	// MaxBackupRequestBytes: JSON-Anfragen des Upload-Wegs.
	MaxBackupRequestBytes = 4 << 20
)

// BackupPackTimeout: So lange darf das Hochladen eines Packs dauern. Mit
// Bandbreitengrenze wählt der Agent die Größe so, dass er darunter bleibt.
const BackupPackTimeout = 10 * time.Minute

// BackupStepTimeout gilt für Abgleich und Abschluss eines Laufs. Der
// Abschluss prüft jeden Chunk des Stands und trägt ihn ein; bei einer großen
// ersten Sicherung dauert das Minuten, und so lange warten auch die Abgleiche
// anderer PCs auf den Index.
const BackupStepTimeout = 30 * time.Minute

// Fehlercodes des Upload-Wegs.
const (
	ErrCodeBackupOff     = "backup_off"       // Sicherung für den PC nicht aktiv
	ErrCodeBackupBusy    = "busy"             // schon 2 Läufe (I17) oder Wartung; Retry-After beachten
	ErrCodeBackupNoSpace = "no_space"         // unter 5 % frei (S10)
	ErrCodeBackupRepo    = "repo_unavailable" // kein Repository, Platte fehlt
	ErrCodeBackupLimit   = "run_limit"        // Höchstmenge je Lauf erreicht, Lauf angehalten (I23)
	ErrCodeBackupRun     = "unknown_run"      // Lauf unbekannt oder beendet
	ErrCodeBackupPolicy  = "policy_changed"   // Sicherungs-Policy des Agents veraltet
	ErrCodeBackupData    = "invalid_data"     // Hash passt nicht, fremder Chunk, Manifest ungültig
)

// BackupRetryAfter: So lange wartet ein Agent nach busy, mit Zufallsanteil
// (Datensicherung-Plan, Abschnitt 4: „wartet auf Server“, kein Fehler).
const BackupRetryAfter = 300

// Auslöser eines Laufs.
const (
	BackupTriggerSchedule = "schedule" // Sicherungsfenster oder Nachholen
	BackupTriggerNow      = "now"      // backup.run
)

// BackupBeginRequest beginnt einen Lauf.
type BackupBeginRequest struct {
	// PolicyVersion ist die Version der Sicherungs-Policy, mit der der
	// Agent sichert. Weicht sie von der des Servers ab, lehnt er ab
	// (policy_changed), und der Agent holt die neue.
	PolicyVersion string `json:"policy_version"`
	Trigger       string `json:"trigger"`
	// CommandID ist der Auftrag backup.run, falls es einer ist.
	CommandID string `json:"command_id,omitempty"`
}

func (r BackupBeginRequest) Validate() error {
	if len(r.PolicyVersion) == 0 || len(r.PolicyVersion) > 64 || !printable(r.PolicyVersion) {
		return errors.New("policy_version: ungültig")
	}
	if r.Trigger != BackupTriggerSchedule && r.Trigger != BackupTriggerNow {
		return fmt.Errorf("trigger: %q unbekannt", truncate(r.Trigger))
	}
	if r.CommandID != "" && !ValidCommandID(r.CommandID) {
		return errors.New("command_id: ungültig")
	}
	return nil
}

// BackupBeginResponse nennt den Lauf.
type BackupBeginResponse struct {
	RunID string `json:"run_id"`
	// LastManifest ist der SHA-256 des Manifests des letzten Stands dieses
	// PCs (I22), leer beim ersten Lauf. Passt die lokale Kopie nicht dazu,
	// verwirft der Agent sie.
	LastManifest string `json:"last_manifest,omitempty"`
	// LimitBytes ist die Höchstmenge neu hochgeladener Bytes in diesem
	// Lauf (I23); 0 heißt ohne Grenze (erster Lauf, nur durch den Platz
	// begrenzt).
	LimitBytes int64 `json:"limit_bytes"`
}

// BackupHaveRequest fragt, welche Chunks dem Server fehlen. Abgeglichen wird
// nur gegen die eigenen Chunks des PCs (I12).
type BackupHaveRequest struct {
	Hashes []string `json:"hashes"`
}

var reHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidHash meldet einen SHA-256 in Kleinbuchstaben.
func ValidHash(s string) bool { return reHash.MatchString(s) }

func (r BackupHaveRequest) Validate() error {
	if len(r.Hashes) == 0 || len(r.Hashes) > MaxBackupHave {
		return fmt.Errorf("hashes: 1 bis %d", MaxBackupHave)
	}
	for i, h := range r.Hashes {
		if !ValidHash(h) {
			return fmt.Errorf("hashes[%d]: kein SHA-256", i)
		}
	}
	return nil
}

// BackupHaveResponse nennt die Positionen der fehlenden Hashes.
type BackupHaveResponse struct {
	Missing []int `json:"missing"`
}

// BackupPackResponse bestätigt einen hochgeladenen Pack.
type BackupPackResponse struct {
	Chunks int `json:"chunks"` // angenommen
	Stored int `json:"stored"` // davon neu gespeichert, die übrigen hatte der Server schon
	// Uploaded ist die Summe der in diesem Lauf hochgeladenen Bytes.
	Uploaded int64 `json:"uploaded"`
}

// BackupCommitRequest schließt den Stand ab. Manifest sind die Chunks des
// Manifests in Reihenfolge, schon hochgeladen.
type BackupCommitRequest struct {
	Manifest []string      `json:"manifest"`
	Report   *BackupReport `json:"report,omitempty"`
}

func (r BackupCommitRequest) Validate() error {
	if r.Report != nil {
		if err := r.Report.Validate(); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	if len(r.Manifest) == 0 || len(r.Manifest) > MaxBackupManifest {
		return fmt.Errorf("manifest: 1 bis %d Chunks", MaxBackupManifest)
	}
	for i, h := range r.Manifest {
		if !ValidHash(h) {
			return fmt.Errorf("manifest[%d]: kein SHA-256", i)
		}
	}
	return nil
}

// BackupCommitResponse nennt den neuen Stand.
type BackupCommitResponse struct {
	Snapshot       string `json:"snapshot"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Files          int64  `json:"files"`
	Size           int64  `json:"size"`
}

// Ausgänge eines Laufs ohne Stand.
const (
	BackupEndAborted = "aborted" // Abbruch: Neustart, Akku, getaktet, Agent-Update, Ende des Fensters
	BackupEndFailed  = "failed"  // Fehler im Agent
)

// BackupEndRequest beendet einen Lauf ohne Stand. Hochgeladenes bleibt; der
// nächste Lauf lädt nur den Rest.
type BackupEndRequest struct {
	Status string `json:"status"`
	Reason string `json:"reason"` // Code, etwa battery, metered, agent_update, window_end, shutdown
	Detail string `json:"detail,omitempty"`
	// Report ist der Bericht bis zum Ende, wenn der Lauf schon gelesen hat.
	Report *BackupReport `json:"report,omitempty"`
}

func (r BackupEndRequest) Validate() error {
	if r.Report != nil {
		if err := r.Report.Validate(); err != nil {
			return fmt.Errorf("report: %w", err)
		}
	}
	if r.Status != BackupEndAborted && r.Status != BackupEndFailed {
		return fmt.Errorf("status: %q unbekannt", truncate(r.Status))
	}
	if !reErrCode.MatchString(r.Reason) {
		return errors.New("reason: ungültiger Code")
	}
	if len(r.Detail) > 500 || !printable(r.Detail) {
		return errors.New("detail: zu lang oder Steuerzeichen")
	}
	return nil
}

// Hochgeladener Pack: application/octet-stream, eine Folge von Datensätzen
// aus Art (1 Byte), SHA-256 (32 Byte), Länge (uint32, Big Endian) und den
// Rohdaten des Chunks. Der Server prüft jeden Hash, komprimiert und
// verschlüsselt selbst (S4). Ein Pack hat höchstens MaxBackupPackChunks
// Chunks und MaxBackupPackBytes Nutzdaten.
const BackupPackContentType = "application/octet-stream"

// Arten von Chunks im Upload.
const (
	BackupChunkData     byte = 1
	BackupChunkManifest byte = 2
)

// BackupChunk ist ein Datensatz im hochgeladenen Pack.
type BackupChunk struct {
	Kind byte
	Hash [32]byte
	Data []byte
}

const backupRecHead = 1 + 32 + 4

// WriteBackupChunk schreibt einen Datensatz.
func WriteBackupChunk(w io.Writer, c BackupChunk) error {
	var head [backupRecHead]byte
	head[0] = c.Kind
	copy(head[1:33], c.Hash[:])
	binary.BigEndian.PutUint32(head[33:], uint32(len(c.Data)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err := w.Write(c.Data)
	return err
}

// BackupPackReader liest einen hochgeladenen Pack und prüft dabei Form,
// Grenzen und jeden Hash.
type BackupPackReader struct {
	r      *bufio.Reader
	chunks int
	bytes  int64
	buf    []byte
}

// NewBackupPackReader liest aus r.
func NewBackupPackReader(r io.Reader) *BackupPackReader {
	return &BackupPackReader{r: bufio.NewReaderSize(r, 64<<10)}
}

// ErrBackupPack ist ein Formfehler im hochgeladenen Pack.
var ErrBackupPack = errors.New("hochgeladener Pack ungültig")

// Next liefert den nächsten Datensatz oder io.EOF. Data gilt nur bis zum
// nächsten Aufruf.
func (p *BackupPackReader) Next() (BackupChunk, error) {
	var head [backupRecHead]byte
	n, err := io.ReadFull(p.r, head[:])
	if n == 0 && errors.Is(err, io.EOF) {
		if p.chunks == 0 {
			return BackupChunk{}, fmt.Errorf("%w: leer", ErrBackupPack)
		}
		return BackupChunk{}, io.EOF
	}
	if err != nil {
		return BackupChunk{}, fmt.Errorf("%w: Kopf abgeschnitten", ErrBackupPack)
	}
	c := BackupChunk{Kind: head[0]}
	copy(c.Hash[:], head[1:33])
	size := binary.BigEndian.Uint32(head[33:])
	switch {
	case c.Kind != BackupChunkData && c.Kind != BackupChunkManifest:
		return BackupChunk{}, fmt.Errorf("%w: Art %d", ErrBackupPack, c.Kind)
	case size == 0 || size > MaxBackupChunk:
		return BackupChunk{}, fmt.Errorf("%w: Chunk mit %d Byte", ErrBackupPack, size)
	case p.chunks >= MaxBackupPackChunks:
		return BackupChunk{}, fmt.Errorf("%w: mehr als %d Chunks", ErrBackupPack, MaxBackupPackChunks)
	case p.bytes+int64(size) > MaxBackupPackBytes:
		return BackupChunk{}, fmt.Errorf("%w: mehr als %d Byte", ErrBackupPack, MaxBackupPackBytes)
	}
	if cap(p.buf) < int(size) {
		p.buf = make([]byte, size, MaxBackupChunk)
	}
	c.Data = p.buf[:size]
	if _, err := io.ReadFull(p.r, c.Data); err != nil {
		return BackupChunk{}, fmt.Errorf("%w: Daten abgeschnitten", ErrBackupPack)
	}
	if sha256.Sum256(c.Data) != c.Hash {
		return BackupChunk{}, fmt.Errorf("%w: Hash passt nicht (%s)", ErrBackupPack, hex.EncodeToString(c.Hash[:]))
	}
	p.chunks++
	p.bytes += int64(size)
	return c, nil
}

// MaxBackupPackBody ist die größte Länge eines hochgeladenen Packs.
const MaxBackupPackBody = MaxBackupPackBytes + MaxBackupPackChunks*backupRecHead
