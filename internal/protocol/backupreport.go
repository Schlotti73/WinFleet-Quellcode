package protocol

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
)

// Grenzen des Berichts eines Sicherungslaufs.
const (
	MaxReportSkipped   = 200  // einzeln genannte Dateien
	MaxReportTop       = 10   // Dateien mit dem größten Zuwachs
	MaxReportExcluded  = 1000 // Ausschlüsse mit Treffern
	MaxReportMarkers   = 300  // gefundene und vermisste Markierungen
	MaxReportWriters   = 100
	MaxReportList      = 64 // Volumes, Kennungsdateien, Einträge von Microsoft
	MaxReportPath      = 4096
	MaxReportMarkerTxt = 4096
	MaxReportVMs       = hyperv.MaxVMs
	MaxReportMissing   = 20 // fehlende Dateien je VM
)

// Gründe, aus denen eine Datei einzeln im Bericht steht.
const (
	SkipUnreadable = "unreadable" // nicht lesbar
	SkipEFS        = "efs"        // EFS, SYSTEM hat den Schlüssel nicht
	SkipReparse    = "reparse"    // Reparse-Point unbekannter Art
	SkipBadName    = "bad_name"   // Name kein gültiges UTF-16 oder nicht darstellbar
	SkipLink       = "link"       // Ziel einer Verknüpfung nicht lesbar
	SkipHardlink   = "hardlink"   // weiterer Name einer Datei, die fehlt
)

// Zustände einer Markierungsdatei im Bericht (I13).
const (
	MarkerConfirmed = "confirmed" // bestätigt, Ordner ausgenommen
	MarkerPending   = "pending"   // wartet auf Bestätigung, gesichert
	MarkerInvalid   = "invalid"   // zu groß, nicht lesbar oder kein UTF-8, gesichert
	MarkerMissing   = "missing"   // bestätigt, aber nicht mehr da
)

// Quellen eines Ausschlusses (Datensicherung-Plan, Abschnitt 5).
const (
	SourceFixed     = "fixed"
	SourceMicrosoft = "microsoft"
	SourceMarker    = "marker"
	SourceRule      = "rule"
)

// Arten eines Laufs im Bericht.
const (
	BackupKindWindow  = "window"   // im Sicherungsfenster
	BackupKindCatchUp = "catch_up" // verpasstes Fenster nachgeholt
	BackupKindNow     = "now"      // backup.run
	BackupKindResume  = "resume"   // nach einem Agent-Update fortgesetzt (I7)
)

// BackupCount zählt Dateien und Bytes.
type BackupCount struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

// Add zählt dazu.
func (c *BackupCount) Add(o BackupCount) { c.Files += o.Files; c.Bytes += o.Bytes }

func (c BackupCount) validate() error {
	if c.Files < 0 || c.Bytes < 0 {
		return errors.New("negative Zählung")
	}
	return nil
}

// BackupExcluded ist ein Ausschluss mit seinen Treffern. Feste Ausschlüsse
// stehen nur mit Treffern im Bericht; einer mit 0 Dateien ist getroffen, aber
// nicht gezählt (Windows und Program Files*, ab Agent 0.10.1).
type BackupExcluded struct {
	Source string `json:"source"`
	Label  string `json:"label"`
	BackupCount
	// New: ein Eintrag der Listen von Microsoft, der beim letzten Lauf
	// noch nicht da war.
	New bool `json:"new,omitempty"`
}

// NotCounted: Der Agent hat den Inhalt des Ordners nicht gezählt.
func (e BackupExcluded) NotCounted() bool { return e.Source == SourceFixed && e.Files == 0 }

// BackupSkipped ist eine einzeln genannte Datei.
type BackupSkipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Size   int64  `json:"size,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// BackupMarker ist eine gefundene oder vermisste Markierungsdatei.
type BackupMarker struct {
	Volume string `json:"volume"`
	// Label nennt das Volume für die Anzeige, etwa "C:"; leer ohne
	// Laufwerksbuchstaben.
	Label   string `json:"label,omitempty"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Content string `json:"content,omitempty"`
	State   string `json:"state"`
	BackupCount
}

// BackupGrowth ist eine Datei mit neu hochgeladenen Bytes.
type BackupGrowth struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Uploaded int64  `json:"uploaded"`
}

// BackupWriter ist der Zustand eines VSS-Writers nach dem Snapshot.
type BackupWriter struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	State   string `json:"state"`
	Failure string `json:"failure,omitempty"`
}

// Guardian-Zertifikate im Bericht (I24).
const (
	GuardianSealed = "sealed" // verschlüsselt im Stand
	GuardianNoKey  = "no_key" // Repository ohne Schlüssel, siehe backup-repo guardian-key
	GuardianFailed = "failed" // nicht lesbar oder keine vorhanden
)

// BackupHyperV sind die VMs eines Hosts in einem Lauf (S6).
type BackupHyperV struct {
	VMs []BackupVM `json:"vms"`
	// Error: Die VMs ließen sich nicht erheben; ihre Dateien sind wie alle
	// anderen gesichert, aber ohne Beschreibung.
	Error string `json:"error,omitempty"`
	// Notes nennt einzelne VMs oder Platten, die sich nicht lesen ließen.
	Notes []string `json:"notes,omitempty"`
	// Guardian ist leer, wenn keine VM ein vTPM hat.
	Guardian string `json:"guardian,omitempty"`
}

// BackupVM ist eine VM im Bericht; die ganze Beschreibung steht im Stand.
type BackupVM struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	State       string `json:"state"`
	TPM         bool   `json:"tpm,omitempty"`
	Consistency string `json:"consistency"` // hyperv.Consistency*
	Reason      string `json:"reason,omitempty"`
	BackupCount        // Dateien der VM im Stand
	// Missing sind Dateien der VM, die nicht im Stand sind: ausgeschlossen,
	// nicht lesbar oder auf einem Netzlaufwerk.
	Missing      []string `json:"missing,omitempty"`
	MissingTotal int      `json:"missing_total,omitempty"`
}

func (h *BackupHyperV) validate() error {
	if len(h.VMs) > MaxReportVMs || len(h.Notes) > MaxReportList || !textOK(h.Error, 1000) {
		return errors.New("hyperv: zu lang")
	}
	switch h.Guardian {
	case "", GuardianSealed, GuardianNoKey, GuardianFailed:
	default:
		return errors.New("hyperv: guardian unbekannt")
	}
	for _, n := range h.Notes {
		if !textOK(n, 1000) {
			return errors.New("hyperv: Hinweis zu lang")
		}
	}
	for _, v := range h.VMs {
		if !hyperv.ValidID(v.ID) || !textOK(v.Name, 1024) || !textOK(v.State, 32) || v.validate() != nil || !hyperv.ValidReason(v.Reason) {
			return errors.New("hyperv: VM ungültig")
		}
		if !hyperv.ValidConsistency(v.Consistency) {
			return errors.New("hyperv: Konsistenz unbekannt")
		}
		if len(v.Missing) > MaxReportMissing || v.MissingTotal < len(v.Missing) {
			return errors.New("hyperv: fehlende Dateien ungültig")
		}
		for _, m := range v.Missing {
			if !textOK(m, MaxReportPath) {
				return errors.New("hyperv: fehlende Dateien ungültig")
			}
		}
	}
	return nil
}

// BackupReport ist der Bericht eines Laufs. Der Agent schickt ihn mit dem
// Abschluss oder dem Ende; der Server prüft ihn und legt ihn zum Lauf.
type BackupReport struct {
	Kind     string `json:"kind"`      // BackupKind*
	FullRead bool   `json:"full_read"` // alle Dateien gelesen (I22)
	// Seconds ist die Dauer des Laufs ab dem Snapshot.
	Seconds int64          `json:"seconds"`
	Writers []BackupWriter `json:"writers"`
	Volumes int            `json:"volumes"`
	// VolumesSkipped sind feste Volumes, die der Agent nicht sichert:
	// ohne NTFS oder ohne Einhängepunkt, oder von VSS nicht unterstützt.
	VolumesSkipped []string    `json:"volumes_skipped,omitempty"`
	Saved          BackupCount `json:"saved"` // gesicherte Dateien mit Größe
	Dirs           int64       `json:"dirs"`
	Links          int64       `json:"links"`
	Hardlinks      int64       `json:"hardlinks"`
	Read           BackupCount `json:"read"`   // gelesen und gechunkt
	Reused         BackupCount `json:"reused"` // aus dem letzten Manifest übernommen
	// Reread sind übernommene Dateien, deren Chunks der Server nicht mehr
	// hatte, etwa nach einer Prüfung mit Befund.
	Reread int64 `json:"reread"`
	// ChangedSameTime zählt beim vollen Lesen Dateien, deren Inhalt sich
	// bei gleicher Größe und Änderungszeit geändert hat.
	ChangedSameTime int64            `json:"changed_same_time"`
	Uploaded        int64            `json:"uploaded"`        // Bytes an den Server
	UploadedChunks  int64            `json:"uploaded_chunks"` // Chunks an den Server
	Stored          int64            `json:"stored"`          // davon neu gespeichert
	Packs           int64            `json:"packs"`
	Excluded        []BackupExcluded `json:"excluded"`
	Cloud           BackupCount      `json:"cloud"` // nur in der Cloud, nicht gelesen
	Skipped         []BackupSkipped  `json:"skipped"`
	SkippedTotal    int64            `json:"skipped_total"`
	Markers         []BackupMarker   `json:"markers"`
	// MicrosoftBad sind Einträge der Listen von Microsoft, die sich nicht
	// deuten ließen.
	MicrosoftBad []string `json:"microsoft_bad,omitempty"`
	// RepoFiles sind Kennungsdateien eines Repositorys auf Volumes, die
	// nicht als Repository in der Sicherungs-Policy stehen.
	RepoFiles      []string       `json:"repo_files,omitempty"`
	RepoVolumes    []string       `json:"repo_volumes,omitempty"` // ganz übersprungen
	Top            []BackupGrowth `json:"top"`
	ManifestBytes  int64          `json:"manifest_bytes"`
	ManifestChunks int            `json:"manifest_chunks"`
	// HyperV gibt es nur mit eingeschalteter Sicherung der VMs.
	HyperV *BackupHyperV `json:"hyperv,omitempty"`
	// DefenderExclusion: Mindestens ein Teil des Laufs war von Defender
	// ausgenommen (E37). Nur möglich, wenn der Server das Feld in der
	// Policy nennt; ein älterer bekommt das Feld also nie.
	DefenderExclusion bool `json:"defender_exclusion,omitempty"`
}

func textOK(s string, max int) bool { return len(s) <= max && utf8.ValidString(s) }

// Validate prüft Grenzen und Werte. Pfade sind nur Text für die Anzeige;
// der Server deutet sie nicht.
func (r *BackupReport) Validate() error {
	switch r.Kind {
	case BackupKindWindow, BackupKindCatchUp, BackupKindNow, BackupKindResume:
	default:
		return fmt.Errorf("kind: %q unbekannt", truncate(r.Kind))
	}
	if r.Seconds < 0 || r.Volumes < 0 || r.Dirs < 0 || r.Links < 0 || r.Hardlinks < 0 || r.Reread < 0 || r.ChangedSameTime < 0 ||
		r.Uploaded < 0 || r.UploadedChunks < 0 || r.Stored < 0 || r.Packs < 0 || r.SkippedTotal < 0 || r.ManifestBytes < 0 || r.ManifestChunks < 0 {
		return errors.New("negative Zahl")
	}
	for _, c := range []BackupCount{r.Saved, r.Read, r.Reused, r.Cloud} {
		if err := c.validate(); err != nil {
			return err
		}
	}
	switch {
	case len(r.Writers) > MaxReportWriters:
		return errors.New("writers: zu viele")
	case len(r.Excluded) > MaxReportExcluded:
		return errors.New("excluded: zu viele")
	case len(r.Skipped) > MaxReportSkipped || int64(len(r.Skipped)) > r.SkippedTotal:
		return errors.New("skipped: zu viele")
	case len(r.Markers) > MaxReportMarkers:
		return errors.New("markers: zu viele")
	case len(r.Top) > MaxReportTop:
		return errors.New("top: zu viele")
	case len(r.VolumesSkipped) > MaxReportList || len(r.MicrosoftBad) > MaxReportList*4 ||
		len(r.RepoFiles) > MaxReportList || len(r.RepoVolumes) > MaxReportList:
		return errors.New("Liste zu lang")
	}
	if r.HyperV != nil {
		if err := r.HyperV.validate(); err != nil {
			return err
		}
	}
	for _, w := range r.Writers {
		if !textOK(w.Name, 256) || !textOK(w.ID, 64) || !textOK(w.State, 64) || !textOK(w.Failure, 16) {
			return errors.New("writers: Text zu lang")
		}
	}
	for _, e := range r.Excluded {
		switch e.Source {
		case SourceFixed, SourceMicrosoft, SourceMarker, SourceRule:
		default:
			return fmt.Errorf("excluded: Quelle %q unbekannt", truncate(e.Source))
		}
		if !textOK(e.Label, MaxReportPath) || e.validate() != nil {
			return errors.New("excluded: ungültig")
		}
	}
	for _, s := range r.Skipped {
		switch s.Reason {
		case SkipUnreadable, SkipEFS, SkipReparse, SkipBadName, SkipLink, SkipHardlink:
		default:
			return fmt.Errorf("skipped: Grund %q unbekannt", truncate(s.Reason))
		}
		if !textOK(s.Path, MaxReportPath) || !textOK(s.Detail, 500) || s.Size < 0 {
			return errors.New("skipped: ungültig")
		}
	}
	for _, m := range r.Markers {
		switch m.State {
		case MarkerConfirmed, MarkerPending, MarkerInvalid, MarkerMissing:
		default:
			return fmt.Errorf("markers: Zustand %q unbekannt", truncate(m.State))
		}
		if !ValidVolumeGUID(m.Volume) || !textOK(m.Label, MaxReportPath) || !textOK(m.Path, MaxReportPath) || (m.SHA256 != "" && !reSHA256.MatchString(m.SHA256)) ||
			!textOK(m.Content, MaxReportMarkerTxt) || m.validate() != nil {
			return errors.New("markers: ungültig")
		}
	}
	for _, g := range r.Top {
		if !textOK(g.Path, MaxReportPath) || g.Size < 0 || g.Uploaded < 0 {
			return errors.New("top: ungültig")
		}
	}
	for _, l := range [][]string{r.VolumesSkipped, r.MicrosoftBad, r.RepoFiles, r.RepoVolumes} {
		for _, s := range l {
			if !textOK(s, MaxReportPath) {
				return errors.New("Eintrag zu lang")
			}
		}
	}
	return nil
}
