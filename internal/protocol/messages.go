package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Pfade der Agent-API auf Port 8443. Nur PathEnroll ist ohne
// Client-Zertifikat erreichbar.
const (
	PathEnroll    = "/v1/enroll"
	PathRenew     = "/v1/renew"
	PathHeartbeat = "/v1/heartbeat"
	PathCommands  = "/v1/commands"
	PathAck       = "/v1/ack"
	PathResult    = "/v1/result"
	// PathRelease liefert signierte Manifeste und Dateien:
	// /v1/release/{agent|runtime}/{version} und …/{version}/file (M8).
	PathRelease = "/v1/release"
	// PathKeyChanges liefert die Schlüsselwechsel (E27), signiert mit dem
	// Notfallschlüssel. Ältere Server antworten mit 404.
	PathKeyChanges = "/v1/keychanges"
)

// Grenzen für Anfragen.
const (
	MaxEnrollBytes  = 16 << 10
	MaxRequestBytes = 64 << 10
	// MaxResultBytes begrenzt ein Ergebnis samt Daten (Inventar).
	MaxResultBytes = 4 << 20
	// PollHold ist die Zeit, die der Server eine Long-Polling-Anfrage hält.
	PollHold = 60 * time.Second
	// MaxCommandsPerPoll begrenzt die Befehle in einer Antwort.
	MaxCommandsPerPoll = 20
)

var (
	reHostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
	reAgentID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reToken    = regexp.MustCompile(`^[A-Z2-7]{52}$`)
	reOSVer    = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,6}){0,3}$`)
	reErrCode  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// OSInfo beschreibt das Betriebssystem neutral. Welche Systeme zugelassen
// sind, entscheidet der Server (Windows 11 x64 in v1), nicht das Protokoll.
type OSInfo struct {
	Family  string `json:"family"`  // "windows", später "linux"
	Version string `json:"version"` // z. B. "10.0.26100"
	Build   int    `json:"build"`
	Edition string `json:"edition,omitempty"`
	Arch    string `json:"arch"` // GOARCH, z. B. "amd64"
}

// Validate prüft Form und Länge, nicht die Zulassung.
func (o OSInfo) Validate() error {
	switch o.Family {
	case "windows", "linux":
	default:
		return fmt.Errorf("os.family: %q unbekannt", truncate(o.Family))
	}
	if !reOSVer.MatchString(o.Version) {
		return errors.New("os.version: ungültig")
	}
	if o.Build < 0 || o.Build > 1_000_000 {
		return errors.New("os.build: ungültig")
	}
	if len(o.Edition) > 64 || !printable(o.Edition) {
		return errors.New("os.edition: ungültig")
	}
	switch o.Arch {
	case "amd64", "arm64", "386":
	default:
		return fmt.Errorf("os.arch: %q unbekannt", truncate(o.Arch))
	}
	return nil
}

// EnrollRequest schickt der Agent beim Beitritt. Der private Schlüssel bleibt
// auf dem PC; übertragen wird nur der Zertifikatsantrag.
type EnrollRequest struct {
	Token    string `json:"token"`
	CSR      []byte `json:"csr"` // DER, in JSON als Base64
	Hostname string `json:"hostname"`
	OS       OSInfo `json:"os"`
	Version  string `json:"agent_version"`
}

func (r EnrollRequest) Validate() error {
	if !ValidToken(r.Token) {
		return errors.New("token: Form ungültig")
	}
	if len(r.CSR) == 0 || len(r.CSR) > 4096 {
		return errors.New("csr: fehlt oder zu groß")
	}
	if !ValidHostname(r.Hostname) {
		return errors.New("hostname: ungültig")
	}
	if !ValidVersion(r.Version) {
		return errors.New("agent_version: ungültig")
	}
	return r.OS.Validate()
}

// EnrollResponse enthält das Zertifikat des Agents und die CA.
type EnrollResponse struct {
	AgentID     string `json:"agent_id"`
	Certificate []byte `json:"certificate"` // DER
	CA          []byte `json:"ca"`          // DER
}

// RenewRequest schickt der Agent über mTLS mit einem neuen Schlüssel.
type RenewRequest struct {
	CSR []byte `json:"csr"`
}

func (r RenewRequest) Validate() error {
	if len(r.CSR) == 0 || len(r.CSR) > 4096 {
		return errors.New("csr: fehlt oder zu groß")
	}
	return nil
}

// RenewResponse enthält das neue Zertifikat.
type RenewResponse struct {
	Certificate []byte `json:"certificate"`
}

// Heartbeat meldet den Zustand des Agents.
type Heartbeat struct {
	Hostname       string `json:"hostname"`
	OS             OSInfo `json:"os"`
	Version        string `json:"agent_version"`
	RuntimeVersion string `json:"runtime_version,omitempty"`
	RebootPending  bool   `json:"reboot_pending"`
	Busy           bool   `json:"busy"`
	// Ab Agent 0.6.0 (M5/M6).
	LoggedOnUsers int       `json:"logged_on_users,omitempty"` // Sitzungen mit angemeldetem Nutzer
	Deferrals     int       `json:"deferrals,omitempty"`       // Verschiebungen seit dem letzten geplanten Lauf
	NextWindow    time.Time `json:"next_window,omitzero"`      // Beginn des nächsten Wartungsfensters
	PolicyVersion string    `json:"policy_version,omitempty"`  // Version der lokal gültigen Policy
	// Defender ist der letzte geprüfte Stand von Microsoft Defender (E20);
	// nil, solange der Agent ihn nicht kennt oder älter als E20 ist.
	Defender *DefenderStatus `json:"defender,omitempty"`
	// Die Version der Sicherungs-Policy steht bewusst nicht hier: Nach einem
	// Rücksprung des Servers auf eine Version vor B2 lehnte er sonst jeden
	// Heartbeat ab, und der Agent erführe nie, dass die Sicherung aus ist.
	// Sie kommt mit dem Beginn eines Sicherungslaufs.
}

func (h Heartbeat) Validate() error {
	if !ValidHostname(h.Hostname) {
		return errors.New("hostname: ungültig")
	}
	if h.LoggedOnUsers < 0 || h.LoggedOnUsers > 1000 || h.Deferrals < 0 || h.Deferrals > 100 {
		return errors.New("logged_on_users oder deferrals außerhalb der Grenzen")
	}
	if len(h.PolicyVersion) > 64 || !printable(h.PolicyVersion) {
		return errors.New("policy_version: ungültig")
	}
	if !ValidVersion(h.Version) {
		return errors.New("agent_version: ungültig")
	}
	if h.RuntimeVersion != "" && !ValidVersion(h.RuntimeVersion) {
		return errors.New("runtime_version: ungültig")
	}
	if h.Defender != nil {
		if err := h.Defender.Validate(); err != nil {
			return err
		}
	}
	return h.OS.Validate()
}

// HeartbeatResponse liefert die Serverzeit, damit der Agent eine stark
// abweichende Uhr erkennt, und die Erneuerungsschwelle.
type HeartbeatResponse struct {
	ServerTime time.Time `json:"server_time"`
	// PolicyVersion: Weicht sie von der lokalen ab, holt der Agent
	// PathPolicy.
	PolicyVersion string `json:"policy_version,omitempty"`
	// BackupPolicyVersion nennt der Server nur Agents ab MinAgentBackup
	// und nur mit eingeschalteter Sicherung. Leer heißt: Sicherung aus, der
	// Agent verwirft seine Sicherungs-Policy und sichert nichts (E21). Das
	// gilt nur, wenn PolicyVersion gesetzt ist: Fehlt sie, konnte der Server
	// nicht auflösen, und der Agent behält beide (BackupOff).
	BackupPolicyVersion string `json:"backup_policy_version,omitempty"`
}

// BackupOff meldet, ob eine Antwort mit diesen Versionen die Sicherung
// abschaltet: Policy-Version gesetzt, Version der Sicherung leer. Eine
// funktionierende Antwort nennt immer eine Policy-Version.
func BackupOff(policyVersion, backupVersion string) bool {
	return policyVersion != "" && backupVersion == ""
}

// PollResponse ist die Antwort auf das Long-Polling. Eine leere Liste heißt:
// nichts zu tun, sofort wieder fragen.
type PollResponse struct {
	Commands      []Command `json:"commands"`
	PolicyVersion string    `json:"policy_version,omitempty"`
	// BackupPolicyVersion wie in HeartbeatResponse.
	BackupPolicyVersion string `json:"backup_policy_version,omitempty"`
}

// AckStatus beschreibt, was der Agent mit einem Befehl gemacht hat.
type AckStatus string

const (
	AckAccepted AckStatus = "accepted" // gültig, in der Warteschlange
	AckRejected AckStatus = "rejected" // Validierung im Agent fehlgeschlagen
	AckExpired  AckStatus = "expired"  // beim Empfang schon abgelaufen
	AckDone     AckStatus = "done"
	AckFailed   AckStatus = "failed"
)

// Ack meldet den Zustand eines Befehls. Error ist ein maschinenlesbarer Code,
// Detail ein kurzer Text für das Webinterface.
type Ack struct {
	CommandID string    `json:"command_id"`
	Status    AckStatus `json:"status"`
	Error     string    `json:"error,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

func (a Ack) Validate() error {
	if !reCommandID.MatchString(a.CommandID) {
		return errors.New("command_id: ungültig")
	}
	switch a.Status {
	case AckAccepted, AckRejected, AckExpired, AckDone, AckFailed:
	default:
		return fmt.Errorf("status: %q unbekannt", truncate(string(a.Status)))
	}
	if a.Error != "" && !reErrCode.MatchString(a.Error) {
		return errors.New("error: ungültiger Code")
	}
	if len(a.Detail) > 500 || !printable(a.Detail) {
		return errors.New("detail: zu lang oder Steuerzeichen")
	}
	return nil
}

// Result ist das Ergebnis eines ausgeführten Auftrags. Der Agent liefert es
// aus dem Spool, auch Tage später und auch doppelt; der Server speichert es
// nur einmal (die Befehls-ID ist der Schlüssel).
type Result struct {
	CommandID  string          `json:"command_id"`
	Status     AckStatus       `json:"status"` // done, failed oder expired
	Error      string          `json:"error,omitempty"`
	Detail     string          `json:"detail,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Data       json.RawMessage `json:"data,omitempty"`
	// Trigger ist leer für Aufträge des Servers und TriggerSchedule für
	// Läufe, die der Agent nach seinem Zeitplan selbst gestartet hat. Für
	// diese gibt es beim Server noch keinen Auftrag; er legt ihn an.
	Trigger string `json:"trigger,omitempty"`
}

// TriggerSchedule kennzeichnet ein Ergebnis eines geplanten Laufs.
const TriggerSchedule = "schedule"

func (r Result) Validate() error {
	if !reCommandID.MatchString(r.CommandID) {
		return errors.New("command_id: ungültig")
	}
	if r.Trigger != "" && r.Trigger != TriggerSchedule {
		return fmt.Errorf("trigger: %q unbekannt", truncate(r.Trigger))
	}
	switch r.Status {
	case AckDone, AckFailed, AckExpired:
	default:
		return fmt.Errorf("status: %q ist kein Endzustand", truncate(string(r.Status)))
	}
	if r.Error != "" && !reErrCode.MatchString(r.Error) {
		return errors.New("error: ungültiger Code")
	}
	if len(r.Detail) > 2000 || !printable(r.Detail) {
		return errors.New("detail: zu lang oder Steuerzeichen")
	}
	if r.FinishedAt.Before(r.StartedAt) {
		return errors.New("finished_at vor started_at")
	}
	if len(r.Data) > 0 && !json.Valid(r.Data) {
		return errors.New("data: kein JSON")
	}
	return nil
}

// Fehlercodes für Acks und API-Antworten.
const (
	ErrCodeUnknownCommand  = "unknown_command"
	ErrCodeInvalidParams   = "invalid_params"
	ErrCodeInvalidEnvelope = "invalid_envelope"
	ErrCodeExpired         = "expired"
	ErrCodeDuplicate       = "duplicate"
	ErrCodeInterrupted     = "interrupted"     // Agent während der Ausführung beendet
	ErrCodeNotImplemented  = "not_implemented" // Befehl bekannt, Ausführung fehlt noch
	ErrCodeTimeout         = "timeout"
	ErrCodeIntegrity       = "integrity" // Prüfsumme, Rechte oder Signatur falsch
	ErrCodeScript          = "script_error"
)

// ErrorCode ordnet einen Validierungsfehler einem Code zu.
func ErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrUnknownCommand):
		return ErrCodeUnknownCommand
	case errors.Is(err, ErrInvalidParams):
		return ErrCodeInvalidParams
	case errors.Is(err, ErrExpired):
		return ErrCodeExpired
	default:
		return ErrCodeInvalidEnvelope
	}
}

// APIError ist der Körper jeder Fehlerantwort der Agent-API.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ValidHostname prüft einen NetBIOS-/DNS-Namen ohne Domäne.
func ValidHostname(h string) bool { return reHostname.MatchString(h) }

// ValidAgentID prüft eine vom Server vergebene Agent-ID.
func ValidAgentID(id string) bool { return reAgentID.MatchString(id) }

// ValidCommandID prüft eine Befehls-ID.
func ValidCommandID(id string) bool { return reCommandID.MatchString(id) }

// ValidToken prüft die Form eines Beitritts-Tokens (32 Byte, Base32 ohne
// Auffüllung).
func ValidToken(t string) bool { return reToken.MatchString(t) }

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
