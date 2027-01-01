package backuprepo

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/notify"
)

// Zustand der Festplatten, auf denen Server und Datensicherung liegen
// (E49). Einmal am Tag liest der Dienst die Werte, die Windows herausgibt,
// und dessen Meldungen über Zugriffe, die wiederholt werden mussten oder
// scheiterten. Die Rohwerte von SMART (ersetzte Sektoren) gibt Windows für
// USB-Platten nicht her; ein gesunder Eintrag heißt deshalb nur, dass
// nichts Auffälliges bekannt ist.

// DisksFile hält das Ergebnis der letzten Prüfung.
const DisksFile = "backup/disks.json"

// Schwellen der Warnungen.
const (
	DiskEventSpan   = 30 * 24 * time.Hour // so weit zurück zählen Meldungen und neue Fehler
	DiskRetrySpan   = 7 * 24 * time.Hour
	unplugSpan      = 10 * time.Second // vom Fehler bis zur Meldung, dass die Platte weg ist
	DiskRetryLimit  = 5                // Wiederholungen in DiskRetrySpan; einzelne kommen bei USB vor
	DiskHot         = 60               // °C, Festplatten und SATA-SSDs
	DiskHotNVMe     = 80
	DiskWearLimit   = 90 // Prozent verbrauchter Lebensdauer einer SSD
	diskReadTimeout = 2 * time.Minute
)

// ErrDisksUnsupported: Auf diesem System liest WinFleet keine Festplatten.
var ErrDisksUnsupported = errors.New("Zustand der Festplatten nur unter Windows")

// DiskPath ist ein Ordner, dessen Festplatte geprüft wird.
type DiskPath struct {
	Path string
	Use  string // Anzeige, etwa „Datensicherung“
}

// Zustand nach Windows.
const (
	DiskHealthy   = "ok"
	DiskWarning   = "warnung"
	DiskUnhealthy = "defekt"
)

// Disk ist eine Festplatte mit ihrem Stand. Werte, die Windows nicht
// kennt, fehlen (nil); eine 0 ist gemessen.
type Disk struct {
	ID    string    `json:"id"` // Kurzform aus Seriennummer und Größe
	Name  string    `json:"name"`
	Size  int64     `json:"size"`
	Bus   string    `json:"bus,omitempty"`
	Uses  []string  `json:"uses"`
	Paths []string  `json:"paths"`
	Seen  time.Time `json:"seen"`
	// Missing: Die Platte war bei der letzten Prüfung nicht erreichbar, etwa
	// weil eine zweite Kopie nur zeitweise angeschlossen ist.
	Missing bool `json:"missing,omitempty"`

	Health      string    `json:"health,omitempty"`
	Temperature *int64    `json:"temperature,omitempty"` // °C
	Hours       *int64    `json:"hours,omitempty"`       // Betriebsstunden
	Wear        *int64    `json:"wear,omitempty"`        // Prozent, nur SSD
	ReadErrors  *int64    `json:"read_errors,omitempty"` // nicht behebbare
	WriteErrors *int64    `json:"write_errors,omitempty"`
	ErrorsAt    time.Time `json:"errors_at,omitzero"` // zuletzt mehr Fehler als davor

	Retries     int       `json:"retries,omitempty"`      // Wiederholungen in DiskEventSpan
	RetriesWeek int       `json:"retries_week,omitempty"` // davon in DiskRetrySpan
	LastRetry   time.Time `json:"last_retry,omitzero"`
	Faults      int       `json:"faults,omitempty"` // gescheiterte Zugriffe, defekte Blöcke
	LastFault   time.Time `json:"last_fault,omitzero"`
	Predicted   time.Time `json:"predicted,omitzero"` // Windows sagt einen Ausfall voraus
}

// Disks ist das Ergebnis einer Prüfung.
type Disks struct {
	At    time.Time `json:"at"`
	Disks []Disk    `json:"disks"`
}

// rawDisks ist die Ausgabe des Skripts (disks_windows.ps1).
type rawDisks struct {
	Disks    []rawDisk    `json:"disks"`
	Arrivals []rawArrival `json:"arrivals"`
	Events   []rawEvent   `json:"events"`
}

type rawDisk struct {
	Path     string `json:"path"`
	Error    string `json:"error"`
	Number   int    `json:"number"`
	Name     string `json:"name"`
	Serial   string `json:"serial"`
	Size     int64  `json:"size"`
	Bus      int    `json:"bus"`
	Health   []int  `json:"health"`
	Temp     *int64 `json:"temp"`
	Hours    *int64 `json:"hours"`
	Wear     *int64 `json:"wear"`
	ReadErr  *int64 `json:"read_errors"`
	WriteErr *int64 `json:"write_errors"`
}

// rawArrival: Windows hat eine Platte unter dieser Nummer erkannt, mit
// Größe 0: Sie wurde abgezogen.
type rawArrival struct {
	At     int64  `json:"at"` // Unix-Millisekunden
	Number int    `json:"number"`
	Serial string `json:"serial"`
	Size   int64  `json:"size"`
}

type rawEvent struct {
	At     int64 `json:"at"`
	ID     int   `json:"id"`
	Number int   `json:"number"`
}

func diskID(serial string, size int64) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%s|%d", strings.TrimSpace(serial), size))
	return hex.EncodeToString(h[:6])
}

// DiskPaths sammelt die Ordner, deren Festplatten zählen: Datenordner des
// Servers, Ziel der .wfbak, Repository und zweite Kopien.
func DiskPaths(data string) ([]DiskPath, error) {
	out := []DiskPath{{data, "Server"}}
	sched, err := LoadSchedule(data)
	if err != nil {
		return nil, err
	}
	if sched.WfbakDir != "" {
		out = append(out, DiskPath{sched.WfbakDir, "Sicherung des Servers"})
	}
	c, err := LoadConfig(data)
	if errors.Is(err, ErrNotConfigured) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out = append(out, DiskPath{c.Path, "Datensicherung"})
	for _, k := range c.Copies {
		out = append(out, DiskPath{k.Path, "zweite Kopie"})
	}
	return out, nil
}

// networkPath: Eine Freigabe hat hier keine Festplatte.
func networkPath(path string) bool {
	return strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//")
}

// CheckDisks liest den Zustand der Festplatten, vergleicht ihn mit dem
// letzten und speichert ihn. detail ist das Ergebnis für die Wartung.
func CheckDisks(ctx context.Context, data string, now time.Time) (detail string, err error) {
	paths, err := DiskPaths(data)
	if err != nil {
		return "", err
	}
	paths = slices.DeleteFunc(paths, func(d DiskPath) bool { return networkPath(d.Path) })
	list := make([]string, len(paths))
	for i, d := range paths {
		list[i] = d.Path
	}
	ctx, cancel := context.WithTimeout(ctx, diskReadTimeout)
	defer cancel()
	raw, err := readRawDisks(ctx, list, now.Add(-DiskEventSpan))
	if err != nil {
		return "", err
	}
	old, err := LoadDisks(data)
	if err != nil {
		old = Disks{} // die Prüfung ersetzt eine unlesbare Datei
	}
	d := assessDisks(raw, paths, old, now)
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeFile(p(data, DisksFile), append(b, '\n')); err != nil {
		return "", err
	}
	return d.summary(now), nil
}

// LoadDisks liest die letzte Prüfung, ohne Datei eine leere.
func LoadDisks(data string) (Disks, error) {
	var d Disks
	b, err := os.ReadFile(p(data, DisksFile))
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return Disks{}, fmt.Errorf("%s: %w", DisksFile, err)
	}
	return d, nil
}

// assessDisks macht aus den Rohwerten den Stand je Platte.
func assessDisks(raw rawDisks, paths []DiskPath, old Disks, now time.Time) Disks {
	out := Disks{At: now}
	index := map[string]int{} // ID → Platz in out.Disks
	number := map[int]string{}
	failed := map[string]bool{}
	for i, r := range raw.Disks {
		if i >= len(paths) {
			break
		}
		if r.Error != "" {
			failed[paths[i].Path] = true
			continue
		}
		id := diskID(r.Serial, r.Size)
		at, ok := index[id]
		if !ok {
			d := Disk{ID: id, Name: diskName(r.Name), Size: r.Size, Bus: busName(r.Bus), Seen: now, Health: healthName(r.Health),
				Temperature: plausible(r.Temp, 1, 150), Hours: r.Hours, Wear: plausible(r.Wear, 0, 255), ReadErrors: r.ReadErr, WriteErrors: r.WriteErr}
			d.ErrorsAt = errorsAt(d, old, now)
			at = len(out.Disks)
			index[id], number[r.Number] = at, id
			out.Disks = append(out.Disks, d)
		}
		d := &out.Disks[at]
		if !slices.Contains(d.Uses, paths[i].Use) {
			d.Uses = append(d.Uses, paths[i].Use)
		}
		d.Paths = append(d.Paths, paths[i].Path)
	}

	slices.SortFunc(raw.Arrivals, func(a, b rawArrival) int { return cmp.Compare(a.At, b.At) })
	logged := loggedIDs(raw)
	for _, e := range raw.Events {
		if e.ID == 51 && unplugged(e, raw.Arrivals) {
			continue
		}
		id := eventDisk(e, raw.Arrivals, number)
		if today, ok := logged[id]; ok {
			id = today
		}
		at, ok := index[id]
		when := time.UnixMilli(e.At).UTC()
		if !ok || now.Sub(when) >= DiskEventSpan {
			continue
		}
		d := &out.Disks[at]
		switch e.ID {
		case 52: // der Datenträger sagt seinen Ausfall voraus
			d.Predicted = later(d.Predicted, when)
		case 7, 154: // defekter Block, Zugriff an der Hardware gescheitert
			d.Faults++
			d.LastFault = later(d.LastFault, when)
		case 11, 51, 153: // Controller, Auslagerung, wiederholter Zugriff
			d.Retries++
			if now.Sub(when) < DiskRetrySpan {
				d.RetriesWeek++
			}
			d.LastRetry = later(d.LastRetry, when)
		}
	}

	// Nicht erreichbare Platten behalten ihren letzten Stand, solange einer
	// ihrer Ordner noch eingetragen ist.
	for _, d := range old.Disks {
		if _, ok := index[d.ID]; !ok && slices.ContainsFunc(d.Paths, func(path string) bool { return failed[path] }) {
			d.Missing = true
			out.Disks = append(out.Disks, d)
		}
	}
	return out
}

// unplugged: Beim Abziehen einer Platte meldet Windows auf einen Schlag
// mehrere gescheiterte Auslagerungen (51) und gleich danach ihr Ende. Das
// ist kein Hinweis auf einen Schaden.
func unplugged(e rawEvent, arrivals []rawArrival) bool {
	return slices.ContainsFunc(arrivals, func(a rawArrival) bool {
		return a.Number == e.Number && a.Size == 0 && a.At >= e.At && a.At-e.At <= unplugSpan.Milliseconds()
	})
}

// loggedIDs übersetzt die Kennung einer Platte aus dem Protokoll in ihre
// heutige. Beide Quellen schreiben die Seriennummer nicht immer gleich:
// Fehlt sie, steht im Protokoll „NULL“ und bei Get-Disk nichts. Was zuletzt
// unter der heutigen Nummer angeschlossen wurde, ist die heutige Platte.
func loggedIDs(raw rawDisks) map[string]string {
	out := map[string]string{}
	for _, r := range raw.Disks {
		if r.Error != "" {
			continue
		}
		var last rawArrival
		for _, a := range raw.Arrivals { // aufsteigend nach Zeit
			if a.Number == r.Number && a.Size > 0 {
				last = a
			}
		}
		if last.Size == r.Size {
			out[diskID(last.Serial, last.Size)] = diskID(r.Serial, r.Size)
		}
	}
	return out
}

// eventDisk ordnet eine Meldung der Platte zu, die damals diese Nummer
// hatte. Windows vergibt die Nummern bei jedem Start neu; bei USB-Platten
// wechseln sie wirklich. Ohne Eintrag davor gilt die heutige Nummer.
func eventDisk(e rawEvent, arrivals []rawArrival, now map[int]string) string {
	id := now[e.Number]
	for _, a := range arrivals { // aufsteigend nach Zeit
		if a.At > e.At {
			break
		}
		if a.Number == e.Number && a.Size > 0 {
			id = diskID(a.Serial, a.Size)
		}
	}
	return id
}

// errorsAt ist der Zeitpunkt, zu dem die nicht behebbaren Fehler zuletzt
// gestiegen sind; beim ersten Blick zählen vorhandene als neu.
func errorsAt(d Disk, old Disks, now time.Time) time.Time {
	var before Disk
	for _, o := range old.Disks {
		if o.ID == d.ID {
			before = o
		}
	}
	if value(d.ReadErrors) > value(before.ReadErrors) || value(d.WriteErrors) > value(before.WriteErrors) {
		return now
	}
	return before.ErrorsAt
}

func value(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// plausible verwirft Werte, mit denen Platten „unbekannt“ meinen, etwa 0 °C.
func plausible(n *int64, lo, hi int64) *int64 {
	if n == nil || *n < lo || *n > hi {
		return nil
	}
	return n
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func diskName(s string) string {
	if s = strings.Join(strings.Fields(s), " "); s == "" {
		return "Festplatte ohne Namen"
	}
	return s
}

// busName nennt die üblichen Anschlüsse aus MSFT_Disk.BusType.
func busName(n int) string {
	return map[int]string{3: "ATA", 7: "USB", 8: "RAID", 9: "iSCSI", 10: "SAS", 11: "SATA", 15: "virtuell", 16: "Speicherplätze", 17: "NVMe"}[n]
}

// healthName nimmt den schlechtesten Zustand (MSFT_Disk, MSFT_PhysicalDisk:
// 0 fehlerfrei, 1 Warnung, 2 fehlerhaft, 5 unbekannt).
func healthName(states []int) string {
	worst := -1
	for _, n := range states {
		if n >= 0 && n <= 2 {
			worst = max(worst, n)
		}
	}
	if worst < 0 {
		return ""
	}
	return []string{DiskHealthy, DiskWarning, DiskUnhealthy}[worst]
}

// Label nennt die Platte mit ihrer Aufgabe, ohne Pfad.
func (d Disk) Label() string { return d.Name + " (" + strings.Join(d.Uses, ", ") + ")" }

// NewErrors: In den letzten 30 Tagen kamen nicht behebbare Fehler dazu.
func (d Disk) NewErrors(now time.Time) bool {
	return !d.ErrorsAt.IsZero() && now.Sub(d.ErrorsAt) < DiskEventSpan
}

// Hot: zu warm bei der letzten Prüfung.
func (d Disk) Hot() bool {
	limit := int64(DiskHot)
	if d.Bus == "NVMe" {
		limit = DiskHotNVMe
	}
	return !d.Missing && value(d.Temperature) >= limit
}

// Problems liefert, was an der Platte auffällt. Die Schlüssel beginnen mit
// „disk.“, ernste mit „disk.bad.“.
func (d Disk) Problems(now time.Time) []notify.Problem {
	var out []notify.Problem
	add := func(key, text string) {
		out = append(out, notify.Problem{Key: "disk." + key + ":" + d.ID, Text: "Festplatte " + d.Label() + ": " + text})
	}
	recent := func(t time.Time, span time.Duration) bool { return !t.IsZero() && now.Sub(t) < span }
	if d.Health == DiskWarning || d.Health == DiskUnhealthy || recent(d.Predicted, DiskEventSpan) {
		add("bad.health", "Windows meldet, dass sie ausfallen kann oder defekt ist. Bald ersetzen")
	}
	if d.NewErrors(now) {
		add("bad.errors", fmt.Sprintf("%d nicht behebbare Lese- und Schreibfehler. Bald ersetzen", value(d.ReadErrors)+value(d.WriteErrors)))
	}
	if recent(d.LastFault, DiskEventSpan) {
		add("bad.faults", fmt.Sprintf("%d Zugriffe in 30 Tagen gescheitert, zuletzt am %s. Kabel prüfen, sonst ersetzen", d.Faults, d.LastFault.Local().Format("02.01.2006")))
	}
	if d.RetriesWeek >= DiskRetryLimit && recent(d.LastRetry, DiskRetrySpan) {
		add("retries", fmt.Sprintf("Windows musste in 7 Tagen %d Zugriffe wiederholen. Kabel und Stromversorgung prüfen, USB-Platten ohne Hub oder Dockingstation anschließen", d.RetriesWeek))
	}
	if d.Hot() {
		add("hot", fmt.Sprintf("%d °C bei der letzten Prüfung. Für Luft sorgen", *d.Temperature))
	}
	if value(d.Wear) >= DiskWearLimit {
		add("wear", fmt.Sprintf("%d %% der vorgesehenen Lebensdauer verbraucht. Ersatz einplanen", *d.Wear))
	}
	return out
}

// DiskProblems sammelt die Befunde aller geprüften Platten.
func DiskProblems(data string, now time.Time) ([]notify.Problem, error) {
	d, err := LoadDisks(data)
	if err != nil {
		return nil, err
	}
	var out []notify.Problem
	for _, x := range d.Disks {
		out = append(out, x.Problems(now)...)
	}
	return out, nil
}

func (d Disks) summary(now time.Time) string {
	n, missing := 0, 0
	for _, x := range d.Disks {
		n += len(x.Problems(now))
		if x.Missing {
			missing++
		}
	}
	checked := len(d.Disks) - missing
	s := fmt.Sprintf("%d Festplatten geprüft", checked)
	if checked == 1 {
		s = "1 Festplatte geprüft"
	}
	if missing > 0 {
		s += fmt.Sprintf(", %d nicht erreichbar", missing)
	}
	if n == 0 {
		return s + "; nichts Auffälliges"
	}
	return s + fmt.Sprintf("; Auffälligkeiten: %d", n)
}
