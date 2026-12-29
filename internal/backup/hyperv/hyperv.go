// Package hyperv beschreibt die VMs eines Hyper-V-Hosts im Stand (S6): eine
// JSON-Datei je VM mit allem, was ein Restore auf einem anderen Host braucht,
// und die Guardian-Zertifikate des Hosts, nur mit dem Wiederherstellungscode
// lesbar (I24).
//
// Beides liegt im Stand in einem eigenen Volume „Hyper-V“, das es auf dem PC
// nicht gibt. Der Agent legt es im Speicher an; ein Restore schreibt es wie
// jedes andere Laufwerk, das dem PC fehlt, nur nach WinFleet-Wiederherstellung.
//
// Agent, Server und winfleet-restore nutzen dieses Paket. Es bindet das
// Repository nicht ein (S7).
package hyperv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// VolumeGUID ist die feste GUID des Volumes mit den Beschreibungen.
	VolumeGUID = "57696e46-6c65-4574-8000-487970657256"
	// VolumeLabel ist seine Bezeichnung.
	VolumeLabel = "Hyper-V"
	// GuardianName ist die Datei mit den Guardian-Zertifikaten.
	GuardianName = "guardian.json"
	// WriterID ist der Hyper-V-VSS-Writer.
	WriterID = "66841cd4-6ded-4f4b-8f17-fd23f8ddc3de"

	// Format ist die Version der Beschreibung.
	Format = 1
	// MaxVMs begrenzt die VMs eines Hosts.
	MaxVMs = 512
	// MaxFile begrenzt eine Beschreibung.
	MaxFile = 4 << 20

	maxFiles = 8192
)

// Konsistenz einer VM im Stand.
const (
	// ConsistencyWriter: im Betrieb über den Hyper-V-Writer und den
	// Sicherungsdienst im Gast, die Festplatten sind wie nach einem
	// ordentlichen Schreibende.
	ConsistencyWriter = "writer"
	// ConsistencyCheckpoint: im Betrieb über einen Produktionsprüfpunkt, den
	// der Agent vor dem Snapshot anlegt und danach löscht. Windows 11 meldet
	// keinen Hyper-V-Writer an.
	ConsistencyCheckpoint = "checkpoint"
	// ConsistencyOff: Die VM war aus.
	ConsistencyOff = "off"
	// ConsistencySaved: Die VM war angehalten, ihr Zustand gespeichert.
	ConsistencySaved = "saved"
	// ConsistencyCrash: wie nach einem Stromausfall.
	ConsistencyCrash = "crash"
)

// Gründe für ConsistencyCrash.
const (
	ReasonNoGuest      = "no_guest_service" // Sicherungsdienst im Gast fehlt oder antwortet nicht
	ReasonSnapVolume   = "snapshot_volume"  // Prüfpunktordner auf einem anderen Volume als die Festplatten
	ReasonNotOffered   = "not_offered"      // Der Writer bietet die VM nicht an
	ReasonNoWriter     = "no_writer"        // kein Hyper-V-Writer
	ReasonWriterFailed = "writer_failed"    // Der Writer meldet einen Fehler
	ReasonState        = "state"            // pausiert oder in einem Übergang
	ReasonCheckpoint   = "checkpoint"       // Der Prüfpunkt für die Sicherung ging nicht
)

// Zustände einer VM, soweit sie hier zählen.
const (
	StateRunning = "running"
	StateOff     = "off"
	StateSaved   = "saved"
	StatePaused  = "paused"
	StateOther   = "other"
)

// Description ist der Inhalt einer Datei <VM-ID>.json.
type Description struct {
	Format int       `json:"format"`
	Host   Host      `json:"host"`
	Taken  time.Time `json:"taken"` // Zeitpunkt des Snapshots
	VM     VM        `json:"vm"`
	// Places sagt, wo die Dateien aus VM.Files im Stand liegen; Dateien auf
	// Volumes, die der Lauf nicht sichert, fehlen darin.
	Places []Place `json:"places"`
	// Recovery ist der Prüfpunkt der Sicherung, nur mit
	// ConsistencyCheckpoint. VM beschreibt dann die VM ohne ihn.
	Recovery *Recovery `json:"recovery,omitempty"`
	// Consistency und Reason: Zustand der Festplatten im Stand.
	Consistency string `json:"consistency"`
	Reason      string `json:"reason,omitempty"`
}

// Place ist der Ort einer Datei im Stand.
type Place struct {
	Path   string `json:"path"`   // auf dem Host
	Volume string `json:"volume"` // GUID des Volumes im Stand
	Rel    string `json:"rel"`    // Pfad auf dem Volume
}

// Recovery ist der Prüfpunkt, den der Agent für den Lauf angelegt hat. Die
// Konfiguration im Stand enthält ihn; seine Festplatten sind die aus VM.Disks.
// Was die VM danach schrieb, steht in den aktiven Festplatten und ist nicht
// sauber. Ein Import wendet den Prüfpunkt deshalb an und löscht ihn.
type Recovery struct {
	ID    string `json:"id"`
	Disks []Disk `json:"disks"` // aktive Festplatten mit Kette bis zur Basis
	// Files sind Dateien, die es nur wegen des Prüfpunkts gibt; sie fehlen in
	// VM.Files.
	Files []string `json:"files"`
}

// Host ist der Hyper-V-Host beim Lauf.
type Host struct {
	Name      string `json:"name"`
	Build     string `json:"build"`     // von Windows, etwa 26200
	Processor string `json:"processor"` // für den Hinweis bei gespeichertem Zustand
	// Version ist die höchste Konfigurationsversion, die der Host kennt.
	Version string `json:"version"`
}

// VM ist die Beschreibung einer virtuellen Maschine.
type VM struct {
	ID         string `json:"id"` // GUID in Kleinbuchstaben
	Name       string `json:"name"`
	Generation int    `json:"generation"`
	Version    string `json:"version"` // Konfigurationsversion
	State      string `json:"state"`
	Processors int    `json:"processors"`
	Memory     Memory `json:"memory"`
	// NestedVirt und CompatCPU sind Einstellungen des Prozessors.
	NestedVirt bool `json:"nested_virt,omitempty"`
	CompatCPU  bool `json:"compat_cpu,omitempty"`

	ConfigPath   string `json:"config_path"`   // Ordner über „Virtual Machines“
	SnapshotPath string `json:"snapshot_path"` // Ordner über „Snapshots“

	StartAction    string `json:"start_action"`
	StartDelay     int    `json:"start_delay"`
	StopAction     string `json:"stop_action"`
	CheckpointType string `json:"checkpoint_type"`
	Notes          string `json:"notes,omitempty"`

	SecureBoot         bool   `json:"secure_boot"`
	SecureBootTemplate string `json:"secure_boot_template,omitempty"`
	TPM                bool   `json:"tpm"`
	Shielded           bool   `json:"shielded,omitempty"`

	Disks       []Disk       `json:"disks"`
	DVDs        []DVD        `json:"dvds"`
	Adapters    []Adapter    `json:"adapters"`
	Checkpoints []Checkpoint `json:"checkpoints"`
	// Devices sind durchgereichte Geräte und GPU-Partitionen; sie kommen auf
	// einem anderen Host nicht mit.
	Devices []string `json:"devices"`

	// GuestBackup: Der Sicherungsdienst im Gast antwortet.
	GuestBackup bool `json:"guest_backup"`
	// Files sind alle Dateien der VM auf dem Host: Konfiguration, Zustand,
	// Prüfpunkte, Festplatten samt Ketten.
	Files []string `json:"files"`
}

// Memory in Byte.
type Memory struct {
	Startup int64 `json:"startup"`
	Dynamic bool  `json:"dynamic"`
	Minimum int64 `json:"minimum,omitempty"`
	Maximum int64 `json:"maximum,omitempty"`
}

// Slot ist der Platz eines Laufwerks.
type Slot struct {
	Controller string `json:"controller"` // SCSI, IDE oder PMEM
	Number     int    `json:"number"`
	Location   int    `json:"location"`
}

// Disk ist eine Festplatte der VM.
type Disk struct {
	Slot
	Path string `json:"path"`
	// PassThrough: eine physische Platte des Hosts, nicht im Stand.
	PassThrough bool `json:"pass_through,omitempty"`
	// Chain ist die Kette von der Datei in Path bis zur Basis.
	Chain []Image `json:"chain"`
}

// Image ist eine VHDX- oder AVHDX-Datei.
type Image struct {
	Path   string `json:"path"`
	Parent string `json:"parent,omitempty"`
	Type   string `json:"type"` // Fixed, Dynamic, Differencing
	Size   int64  `json:"size"` // Größe der virtuellen Platte
}

// DVD ist ein DVD-Laufwerk, Path leer ohne Medium.
type DVD struct {
	Slot
	Path string `json:"path,omitempty"`
}

// Adapter ist ein Netzwerkadapter.
type Adapter struct {
	Name       string `json:"name"`
	Switch     string `json:"switch,omitempty"`
	MAC        string `json:"mac"` // 12 Hex-Zeichen
	DynamicMAC bool   `json:"dynamic_mac"`
	Legacy     bool   `json:"legacy,omitempty"`
	Spoofing   bool   `json:"spoofing,omitempty"`
	VLANMode   string `json:"vlan_mode,omitempty"` // Untagged, Access, Trunk …
	VLAN       int    `json:"vlan,omitempty"`      // Access
}

// Checkpoint ist ein Prüfpunkt.
type Checkpoint struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Parent  string    `json:"parent,omitempty"`
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
	Disks   []string  `json:"disks"`
}

var reGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidID meldet eine GUID in Kleinbuchstaben.
func ValidID(s string) bool { return reGUID.MatchString(s) }

// FileName ist der Name der Beschreibung einer VM im Stand.
func FileName(id string) string { return id + ".json" }

// ParseFileName liefert die VM-ID zu einem Dateinamen.
func ParseFileName(name string) (string, bool) {
	id, ok := strings.CutSuffix(name, ".json")
	return id, ok && ValidID(id)
}

// Encode prüft die Beschreibung und schreibt sie als JSON.
func (d *Description) Encode() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err == nil && len(b) > MaxFile {
		err = errors.New("Beschreibung zu groß")
	}
	return b, err
}

// Parse liest eine Beschreibung streng.
func Parse(r io.Reader) (*Description, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFile {
		return nil, errors.New("Beschreibung zu groß")
	}
	d := &Description{}
	if err := decodeStrict(b, d); err != nil {
		return nil, fmt.Errorf("Beschreibung der VM: %w", err)
	}
	if err := d.Validate(); err != nil {
		return nil, fmt.Errorf("Beschreibung der VM: %w", err)
	}
	return d, nil
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("Daten nach dem Ende")
	}
	return nil
}

// Validate prüft die ganze Beschreibung.
func (d *Description) Validate() error {
	if d.Format != Format {
		return fmt.Errorf("Format %d, erwartet %d", d.Format, Format)
	}
	if err := d.Host.Validate(); err != nil {
		return err
	}
	if !ValidConsistency(d.Consistency) {
		return fmt.Errorf("consistency %q unbekannt", d.Consistency)
	}
	if (d.Recovery != nil) != (d.Consistency == ConsistencyCheckpoint) {
		return errors.New("recovery passt nicht zu consistency")
	}
	if r := d.Recovery; r != nil {
		if !ValidID(r.ID) || len(r.Files) > maxFiles {
			return errors.New("recovery: ungültig")
		}
		if err := validDisks(r.Disks); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
		if err := validFiles(r.Files); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
	}
	if !ValidReason(d.Reason) {
		return errors.New("reason unbekannt")
	}
	if len(d.Places) > maxFiles {
		return errors.New("places: zu viele")
	}
	for _, p := range d.Places {
		if !path(p.Path) || !text(p.Volume, 64) || !path(p.Rel) || p.Path == "" || p.Volume == "" || p.Rel == "" {
			return errors.New("places: ungültig")
		}
	}
	return d.VM.Validate()
}

// ValidConsistency meldet eine bekannte Konsistenz.
func ValidConsistency(s string) bool {
	switch s {
	case ConsistencyWriter, ConsistencyCheckpoint, ConsistencyOff, ConsistencySaved, ConsistencyCrash:
		return true
	}
	return false
}

// ValidReason meldet einen bekannten Grund oder keinen.
func ValidReason(s string) bool {
	switch s {
	case "", ReasonNoGuest, ReasonSnapVolume, ReasonNotOffered, ReasonNoWriter, ReasonWriterFailed, ReasonState, ReasonCheckpoint:
		return true
	}
	return false
}

// Validate prüft den Host.
func (h Host) Validate() error {
	if !text(h.Name, 256) || !text(h.Build, 64) || !text(h.Processor, 256) || !text(h.Version, 32) {
		return errors.New("host: Text zu lang oder unzulässig")
	}
	return nil
}

func text(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func path(s string) bool { return text(s, 4096) }

// Validate prüft eine VM. Texte kommen vom Host und sind nur Anzeige oder
// Eingabe für geprüfte Schritte, nie Teil eines Befehls.
func (v *VM) Validate() error {
	if !ValidID(v.ID) {
		return errors.New("vm: id ist keine GUID")
	}
	if v.Name == "" || !text(v.Name, 1024) {
		return errors.New("vm: Name fehlt oder unzulässig")
	}
	if v.Generation != 1 && v.Generation != 2 {
		return fmt.Errorf("vm: Generation %d", v.Generation)
	}
	switch v.State {
	case StateRunning, StateOff, StateSaved, StatePaused, StateOther:
	default:
		return fmt.Errorf("vm: Zustand %q", v.State)
	}
	if v.Processors < 0 || v.StartDelay < 0 || v.Memory.Startup < 0 || v.Memory.Minimum < 0 || v.Memory.Maximum < 0 {
		return errors.New("vm: negative Zahl")
	}
	for _, s := range []string{v.Version, v.StartAction, v.StopAction, v.CheckpointType} {
		if !text(s, 64) {
			return errors.New("vm: Text zu lang")
		}
	}
	if !path(v.ConfigPath) || !path(v.SnapshotPath) || !text(v.SecureBootTemplate, 256) ||
		len(v.Notes) > 64<<10 || !utf8.ValidString(v.Notes) {
		return errors.New("vm: Text zu lang oder unzulässig")
	}
	if len(v.DVDs) > 512 || len(v.Adapters) > 256 || len(v.Checkpoints) > 512 || len(v.Devices) > 256 || len(v.Files) > maxFiles {
		return errors.New("vm: Liste zu lang")
	}
	if err := validDisks(v.Disks); err != nil {
		return err
	}
	for _, d := range v.DVDs {
		if err := d.Slot.validate(); err != nil {
			return err
		}
		if !path(d.Path) {
			return errors.New("vm: DVD ungültig")
		}
	}
	for _, a := range v.Adapters {
		if !text(a.Name, 1024) || !text(a.Switch, 1024) || !text(a.VLANMode, 32) || a.VLAN < 0 || a.VLAN > 4095 || !validMAC(a.MAC) {
			return errors.New("vm: Netzwerkadapter ungültig")
		}
	}
	for _, c := range v.Checkpoints {
		if !ValidID(c.ID) || (c.Parent != "" && !ValidID(c.Parent)) || !text(c.Name, 1024) || !text(c.Type, 64) || len(c.Disks) > 512 {
			return errors.New("vm: Prüfpunkt ungültig")
		}
		for _, p := range c.Disks {
			if !path(p) {
				return errors.New("vm: Prüfpunkt ungültig")
			}
		}
	}
	for _, s := range v.Devices {
		if !text(s, 1024) {
			return errors.New("vm: Gerät ungültig")
		}
	}
	return validFiles(v.Files)
}

func validDisks(l []Disk) error {
	if len(l) > 512 {
		return errors.New("vm: zu viele Festplatten")
	}
	for _, d := range l {
		if err := d.Slot.validate(); err != nil {
			return err
		}
		if !path(d.Path) || len(d.Chain) > 256 {
			return errors.New("vm: Festplatte ungültig")
		}
		for _, i := range d.Chain {
			if !path(i.Path) || !path(i.Parent) || !text(i.Type, 32) || i.Size < 0 {
				return errors.New("vm: Festplatte ungültig")
			}
		}
	}
	return nil
}

func validFiles(l []string) error {
	for _, s := range l {
		if s == "" || !path(s) {
			return errors.New("vm: Datei ungültig")
		}
	}
	return nil
}

// SplitRecovery trennt den Prüfpunkt id der Sicherung von der VM: Danach
// beschreibt v die VM, wie sie beim Prüfpunkt war, mit dessen Festplatten.
// Bei einem Fehler bleibt v unverändert.
func (v *VM) SplitRecovery(id string) (*Recovery, error) {
	at := slices.IndexFunc(v.Checkpoints, func(c Checkpoint) bool { return c.ID == id })
	if at < 0 {
		return nil, errors.New("Prüfpunkt der Sicherung fehlt in der Beschreibung")
	}
	frozen := map[string]bool{}
	for _, p := range v.Checkpoints[at].Disks {
		frozen[strings.ToLower(p)] = true
	}
	r := &Recovery{ID: id, Disks: []Disk{}, Files: []string{}}
	disks := make([]Disk, 0, len(v.Disks))
	active := map[string]bool{}
	for _, d := range v.Disks {
		if d.PassThrough || d.Path == "" {
			disks = append(disks, d)
			continue
		}
		if len(d.Chain) < 2 || !frozen[strings.ToLower(d.Chain[1].Path)] {
			return nil, fmt.Errorf("Festplatte %s ist nicht im Prüfpunkt der Sicherung", d.Path)
		}
		r.Disks = append(r.Disks, d)
		active[strings.ToLower(d.Path)], active[strings.ToLower(d.Chain[0].Path)] = true, true
		d.Path, d.Chain = d.Chain[1].Path, d.Chain[1:]
		disks = append(disks, d)
	}
	files := make([]string, 0, len(v.Files))
	for _, f := range v.Files {
		low := strings.ToLower(f)
		if active[low] || strings.Contains(low, `\snapshots\`+id) {
			r.Files = append(r.Files, f)
		} else {
			files = append(files, f)
		}
	}
	v.Disks, v.Files = disks, files
	v.Checkpoints = slices.Concat(v.Checkpoints[:at], v.Checkpoints[at+1:])
	return r, nil
}

func (s Slot) validate() error {
	switch s.Controller {
	case "SCSI", "IDE", "PMEM":
	default:
		return fmt.Errorf("vm: Controller %q", s.Controller)
	}
	if s.Number < 0 || s.Number > 63 || s.Location < 0 || s.Location > 255 {
		return errors.New("vm: Platz am Controller")
	}
	return nil
}

func validMAC(s string) bool {
	if s == "" {
		return true
	}
	if len(s) != 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Selectable sagt, ob sich die VM im Betrieb sauber sichern lässt: über einen
// Prüfpunkt oder, wenn der nicht geht, über den Hyper-V-Writer. Eine VM, die
// der Writer nicht im Betrieb sichern kann, versetzte er in den gespeicherten
// Zustand, also in eine Pause. reason nennt den Grund für crash.
func (v *VM) Selectable() (ok bool, reason string) {
	if v.State != StateRunning {
		return false, ""
	}
	if !v.GuestBackup {
		return false, ReasonNoGuest
	}
	return true, ""
}

// Rate bestimmt die Konsistenz einer VM ohne Prüfpunkt der Sicherung nach dem
// Snapshot. selected: beim Writer
// ausgewählt; writer: "" sauber, sonst der Grund, aus dem er ausfällt;
// reason: warum die VM nicht ausgewählt wurde.
func (v *VM) Rate(selected bool, writer, reason string) (consistency, why string) {
	switch v.State {
	case StateOff:
		return ConsistencyOff, ""
	case StateSaved:
		return ConsistencySaved, ""
	case StateRunning:
	default:
		return ConsistencyCrash, ReasonState
	}
	switch {
	case selected && writer == "":
		return ConsistencyWriter, ""
	case reason != "":
		return ConsistencyCrash, reason
	case writer != "":
		return ConsistencyCrash, writer
	}
	return ConsistencyCrash, ReasonNotOffered
}
