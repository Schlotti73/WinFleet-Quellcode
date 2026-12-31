// Package protocol enthält die Nachrichten zwischen Agent und Server, die feste
// Befehlsliste und die Validierung. Server und Agent nutzen denselben Code; der
// Agent validiert jeden Befehl selbst, weil er dem Server an dieser Stelle
// gerade nicht vertraut.
//
// Kein Befehl nimmt Skripttext, Dateipfade, freie Argumente oder URLs an.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Name ist der Name eines Befehls aus der festen Liste.
type Name string

// Die feste Befehlsliste (Projektplan, Abschnitt Befehlsliste). Jeder neue
// Befehl vergrößert die Reichweite eines übernommenen Servers und muss erst im
// Projektplan begründet werden.
const (
	CmdInventoryScan   Name = "inventory.scan"
	CmdWingetSearch    Name = "winget.search"
	CmdWingetUpgrade   Name = "winget.upgrade"
	CmdWingetInstall   Name = "winget.install"
	CmdWingetUninstall Name = "winget.uninstall"
	CmdWingetReinstall Name = "winget.reinstall"
	CmdWUScan          Name = "wu.scan"
	CmdWUInstall       Name = "wu.install"
	CmdSystemReboot    Name = "system.reboot"
	CmdRunNow          Name = "run.now"
	CmdAgentUpdate     Name = "agent.update"
	// CmdDefenderUpdate aktualisiert die Definitionen von Microsoft Defender
	// sofort (E20). Ohne Parameter; das Update selbst kommt über Defender.
	CmdDefenderUpdate Name = "defender.update"
	// CmdBackupRun startet einen Sicherungslauf sofort (S8, ab B2). Ohne
	// Parameter; der Server bietet ihn nur PCs mit aktiver Sicherung an,
	// und der Agent lehnt ohne eigene Sicherungs-Policy ab (E21).
	CmdBackupRun Name = "backup.run"
	// CmdBackupRestore schreibt einen Eintrag eines Stands mit allem darunter
	// zurück (S8, ab B5): im Modus ordner nach C:\WinFleet-Wiederherstellung,
	// im Modus original nur mit lokalem Vermerk (restore-allow, S17). Kein
	// freier Zielpfad, nichts wird überschrieben.
	CmdBackupRestore Name = "backup.restore"
	// CmdBackupCancel hält den genannten laufenden Sicherungslauf sofort an
	// (E38). Er löscht nichts und trifft keinen anderen, auch keinen späteren
	// Lauf.
	CmdBackupCancel Name = "backup.cancel"
	// CmdInventoryMeasure misst die Installationsordner der Programme ohne
	// Größenangabe (E39). Ohne Parameter; welche Ordner das sind, bestimmt
	// der Agent aus der Registry.
	CmdInventoryMeasure Name = "inventory.measure"
	// CmdSoftwareRemove entfernt ein Programm still, das nicht aus winget
	// stammt (E40). Der Server nennt nur die Kennung aus dem Inventar, nie
	// einen Befehl oder Schalter.
	CmdSoftwareRemove Name = "software.remove"
)

// Grenzen der Parameter.
const (
	MaxQueryLen        = 100
	MaxExcludeKB       = 200
	MaxRebootDelay     = 3600 // Sekunden
	MaxChosenUpdates   = 100
	MaxCommandLifetime = 7 * 24 * time.Hour
	MaxParamsBytes     = 16 << 10
	commandIDLen       = 32
)

var (
	reCommandID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	rePackageID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
	reKB        = regexp.MustCompile(`^KB[0-9]{6,8}$`)
	reVersion   = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
	reSnapshot  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Fehler der Validierung. Sie werden mit Kontext verpackt; Aufrufer prüfen mit
// errors.Is.
var (
	ErrUnknownCommand  = errors.New("unbekannter Befehl")
	ErrInvalidParams   = errors.New("ungültige Parameter")
	ErrInvalidEnvelope = errors.New("ungültige Befehlshülle")
	ErrExpired         = errors.New("Befehl abgelaufen")
)

// Command ist die Hülle eines Befehls, wie er über die Leitung geht.
type Command struct {
	ID        string          `json:"id"`
	Name      Name            `json:"name"`
	Params    json.RawMessage `json:"params,omitempty"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
}

// Parameter der einzelnen Befehle.
type (
	// NoParams gilt für Befehle ohne Parameter.
	NoParams struct{}

	SearchParams struct {
		Query string `json:"query"`
	}

	PackageParams struct {
		ID string `json:"id"`
	}

	WUInstallParams struct {
		ExcludeKB []string `json:"exclude_kb"`
	}

	RebootParams struct {
		DelaySeconds int `json:"delay_seconds"`
	}

	// RunNowParams: Mit Updates installiert der Teil Windows Update genau die
	// genannten, von einem Admin angehakten Updates (E48) statt des Umfangs
	// von E14. Es sind UpdateIDs von Microsoft; der Agent nimmt nur, was
	// Windows Update ihm selbst anbietet. Nur für Agents ab
	// MinAgentUpdateChoice, ältere lehnen das Feld ab.
	RunNowParams struct {
		Parts   []Part   `json:"parts"`
		Updates []string `json:"updates,omitempty"`
	}

	AgentUpdateParams struct {
		Version string `json:"version"`
	}

	// BackupRestoreParams nennen Stand, Eintrag und Modus (S8).
	BackupRestoreParams struct {
		Snapshot string      `json:"snapshot"` // 32 Hex-Zeichen, Kleinbuchstaben
		Entry    uint64      `json:"entry"`    // Eintrags-ID aus dem Manifest
		Mode     RestoreMode `json:"mode"`
	}

	// BackupCancelParams nennen den Lauf, wie ihn der Server zu Beginn
	// vergeben hat.
	BackupCancelParams struct {
		Run string `json:"run"` // 32 Hex-Zeichen, Kleinbuchstaben
	}
)

// RestoreMode ist das Ziel von backup.restore.
type RestoreMode string

const (
	RestoreFolder   RestoreMode = "ordner"   // C:\WinFleet-Wiederherstellung\<Stand>
	RestoreOriginal RestoreMode = "original" // an den alten Ort, nur mit lokalem Vermerk
)

// Part ist ein Teil eines vollständigen Laufs. Die Reihenfolge der Ausführung
// ist fest (winget, Windows Update, Neustart-Entscheidung), unabhängig von der
// Reihenfolge in der Liste.
type Part string

const (
	PartWinget Part = "winget"
	PartWU     Part = "wu"
	PartReboot Part = "reboot"
)

type spec struct {
	newParams func() validator
}

type validator interface{ validate() error }

var commands = map[Name]spec{
	CmdInventoryScan:    {func() validator { return &NoParams{} }},
	CmdWingetSearch:     {func() validator { return &SearchParams{} }},
	CmdWingetUpgrade:    {func() validator { return &PackageParams{} }},
	CmdWingetInstall:    {func() validator { return &PackageParams{} }},
	CmdWingetUninstall:  {func() validator { return &PackageParams{} }},
	CmdWingetReinstall:  {func() validator { return &PackageParams{} }},
	CmdWUScan:           {func() validator { return &NoParams{} }},
	CmdWUInstall:        {func() validator { return &WUInstallParams{} }},
	CmdSystemReboot:     {func() validator { return &RebootParams{} }},
	CmdRunNow:           {func() validator { return &RunNowParams{} }},
	CmdAgentUpdate:      {func() validator { return &AgentUpdateParams{} }},
	CmdDefenderUpdate:   {func() validator { return &NoParams{} }},
	CmdBackupRun:        {func() validator { return &NoParams{} }},
	CmdBackupRestore:    {func() validator { return &BackupRestoreParams{} }},
	CmdBackupCancel:     {func() validator { return &BackupCancelParams{} }},
	CmdInventoryMeasure: {func() validator { return &NoParams{} }},
	CmdSoftwareRemove:   {func() validator { return &SoftwareRemoveParams{} }},
}

// Names liefert alle bekannten Befehle.
func Names() []Name {
	out := make([]Name, 0, len(commands))
	for n := range commands {
		out = append(out, n)
	}
	return out
}

// Known meldet, ob ein Befehl in der festen Liste steht.
func Known(n Name) bool { _, ok := commands[n]; return ok }

func (NoParams) validate() error { return nil }

// Validate prüft einen Suchbegriff wie beim Befehl winget.search.
func (p SearchParams) Validate() error { return p.validate() }

func (p SearchParams) validate() error {
	q := p.Query
	if !utf8.ValidString(q) {
		return errors.New("query: kein gültiges UTF-8")
	}
	if strings.TrimSpace(q) == "" {
		return errors.New("query: leer")
	}
	if utf8.RuneCountInString(q) > MaxQueryLen {
		return fmt.Errorf("query: länger als %d Zeichen", MaxQueryLen)
	}
	// Erlaubt sind Buchstaben, Ziffern, Leerzeichen und wenige Satzzeichen,
	// die in Paketnamen vorkommen (Notepad++, Paint.NET, C#, 7-Zip).
	for _, r := range q {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
		case r == ' ', r == '.', r == '+', r == '_', r == '-', r == '#':
		default:
			return fmt.Errorf("query: unzulässiges Zeichen %q", r)
		}
	}
	return nil
}

// ValidPackageID meldet, ob id eine zulässige winget-Paket-ID ist.
func ValidPackageID(id string) bool {
	return rePackageID.MatchString(id) && !strings.Contains(id, "..")
}

func (p PackageParams) validate() error {
	if !ValidPackageID(p.ID) {
		return fmt.Errorf("id: %q ist keine zulässige Paket-ID", truncate(p.ID))
	}
	return nil
}

// ValidKB meldet, ob kb eine zulässige KB-Nummer ist.
func ValidKB(kb string) bool { return reKB.MatchString(kb) }

func (p WUInstallParams) validate() error {
	if len(p.ExcludeKB) > MaxExcludeKB {
		return fmt.Errorf("exclude_kb: mehr als %d Einträge", MaxExcludeKB)
	}
	seen := make(map[string]bool, len(p.ExcludeKB))
	for _, kb := range p.ExcludeKB {
		if !ValidKB(kb) {
			return fmt.Errorf("exclude_kb: %q ist keine KB-Nummer", truncate(kb))
		}
		if seen[kb] {
			return fmt.Errorf("exclude_kb: %s doppelt", kb)
		}
		seen[kb] = true
	}
	return nil
}

func (p RebootParams) validate() error {
	if p.DelaySeconds < 0 || p.DelaySeconds > MaxRebootDelay {
		return fmt.Errorf("delay_seconds: außerhalb 0..%d", MaxRebootDelay)
	}
	return nil
}

func (p RunNowParams) validate() error {
	if len(p.Parts) == 0 {
		return errors.New("parts: leer")
	}
	seen := map[Part]bool{}
	for _, part := range p.Parts {
		switch part {
		case PartWinget, PartWU, PartReboot:
		default:
			return fmt.Errorf("parts: unbekannter Teil %q", truncate(string(part)))
		}
		if seen[part] {
			return fmt.Errorf("parts: %s doppelt", part)
		}
		seen[part] = true
	}
	if len(p.Updates) == 0 {
		return nil
	}
	if !seen[PartWU] || seen[PartWinget] {
		return errors.New("updates: nur mit dem Teil wu und ohne winget")
	}
	if len(p.Updates) > MaxChosenUpdates {
		return fmt.Errorf("updates: mehr als %d Einträge", MaxChosenUpdates)
	}
	ids := make(map[string]bool, len(p.Updates))
	for _, id := range p.Updates {
		if !ValidUpdateID(id) {
			return fmt.Errorf("updates: %q ist keine UpdateID", truncate(id))
		}
		if ids[id] {
			return fmt.Errorf("updates: %s doppelt", id)
		}
		ids[id] = true
	}
	return nil
}

// ValidVersion meldet, ob v eine Version der Form MAJOR.MINOR.PATCH ist.
func ValidVersion(v string) bool { return reVersion.MatchString(v) }

func (p AgentUpdateParams) validate() error {
	if !ValidVersion(p.Version) {
		return fmt.Errorf("version: %q ist keine Version der Form 1.2.3", truncate(p.Version))
	}
	return nil
}

func (p BackupRestoreParams) validate() error {
	if !reSnapshot.MatchString(p.Snapshot) {
		return fmt.Errorf("snapshot: %q ist keine Stand-ID aus 32 Hex-Zeichen", truncate(p.Snapshot))
	}
	if p.Entry == 0 {
		return errors.New("entry: fehlt")
	}
	switch p.Mode {
	case RestoreFolder, RestoreOriginal:
	default:
		return fmt.Errorf("mode: %q ist weder ordner noch original", truncate(string(p.Mode)))
	}
	return nil
}

func (p BackupCancelParams) validate() error {
	if !reSnapshot.MatchString(p.Run) {
		return fmt.Errorf("run: %q ist keine Lauf-ID aus 32 Hex-Zeichen", truncate(p.Run))
	}
	return nil
}

// NewCommand baut einen gültigen Befehl. Der Server nutzt das beim Anlegen
// eines Auftrags, damit nur Gültiges in die Datenbank gelangt.
func NewCommand(id string, name Name, params any, issued time.Time, lifetime time.Duration) (Command, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return Command{}, fmt.Errorf("%w: %v", ErrInvalidParams, err)
		}
		raw = b
	}
	c := Command{ID: id, Name: name, Params: raw, IssuedAt: issued.UTC(), ExpiresAt: issued.Add(lifetime).UTC()}
	if _, err := c.Validate(issued); err != nil {
		return Command{}, err
	}
	return c, nil
}

// Validate prüft Hülle und Parameter und liefert die dekodierten Parameter
// (ein Zeiger auf einen der Parameter-Typen). now dient der Ablaufprüfung.
func (c Command) Validate(now time.Time) (any, error) {
	if !reCommandID.MatchString(c.ID) {
		return nil, fmt.Errorf("%w: id", ErrInvalidEnvelope)
	}
	s, ok := commands[c.Name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownCommand, truncate(string(c.Name)))
	}
	if c.IssuedAt.IsZero() || c.ExpiresAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) {
		return nil, fmt.Errorf("%w: Zeitangaben", ErrInvalidEnvelope)
	}
	if c.ExpiresAt.Sub(c.IssuedAt) > MaxCommandLifetime {
		return nil, fmt.Errorf("%w: Laufzeit über %s", ErrInvalidEnvelope, MaxCommandLifetime)
	}
	if !now.Before(c.ExpiresAt) {
		return nil, ErrExpired
	}
	if len(c.Params) > MaxParamsBytes {
		return nil, fmt.Errorf("%w: zu groß", ErrInvalidParams)
	}
	p := s.newParams()
	raw := bytes.TrimSpace(c.Params)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		raw = []byte("{}")
	}
	if err := DecodeStrict(bytes.NewReader(raw), p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	return p, nil
}

// DecodeStrict dekodiert genau einen JSON-Wert, lehnt unbekannte Felder ab und
// duldet nichts danach.
func DecodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("Daten nach dem JSON-Wert")
	}
	return nil
}

func truncate(s string) string {
	const max = 40
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
