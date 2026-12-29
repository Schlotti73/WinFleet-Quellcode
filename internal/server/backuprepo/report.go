package backuprepo

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Berichte der Seite Analyse (E45): dieselbe Auswertung wie backup-repo
// analyze, als Datei im Datenordner. Je Auswahl bleibt der letzte Bericht.
// Er ist jederzeit neu zu haben und gehört deshalb nicht in die .wfbak.

const (
	reportDir = "analyze" // unter backup/
	// MaxReports: so viele Auswahlen bleiben gespeichert.
	MaxReports = 10
	// reportRows begrenzt jede Tabelle eines Berichts.
	reportRows = 1000
)

// Report ist eine Auswertung.
type Report struct {
	PCs    []string // Auswahl: keiner, einer oder zwei
	At     time.Time
	Took   time.Duration
	By     string
	Usage  []repo.PCUsage
	Levels []repo.ShareLevel
	Stands []ReportPC
	Match  *PathMatch `json:",omitempty"` // nur bei zwei PCs
}

// ReportPC ist der letzte Stand eines PCs.
type ReportPC struct {
	PC         string
	Snapshot   string // leer: kein Stand
	Created    time.Time
	Total      Group
	Small      Group
	Folders    []Group
	Shared     []Group // Ordner mit den meisten gemeinsamen Daten
	Types      []Group
	ExcludedAt time.Time // Beginn des Laufs
	Excluded   []protocol.BackupExcluded
}

// ReportKey benennt eine Auswahl, unabhängig von der Reihenfolge.
func ReportKey(pcs []string) string {
	if len(pcs) == 0 {
		return "alle"
	}
	l := slices.Clone(pcs)
	slices.Sort(l)
	return strings.Join(l, "+")
}

// BuildReport wertet aus. pcs sind höchstens zwei.
func BuildReport(ctx context.Context, s *repo.Store, pcs []backup.ID) (Report, error) {
	var r Report
	var err error
	if r.Usage, r.Levels, err = s.Index.Usage(ctx); err != nil {
		return r, err
	}
	var as []Analysis
	for _, pc := range pcs {
		r.PCs = append(r.PCs, pc.String())
		p := ReportPC{PC: pc.String()}
		a, err := Analyze(ctx, s, pc)
		if err != nil && !errors.Is(err, repo.ErrNotFound) {
			return r, err
		}
		if err == nil {
			p.Snapshot, p.Created, p.Total, p.Small = a.Snapshot.ID.String(), a.Snapshot.Created, a.Total, a.Small
			p.Folders, p.Shared, p.Types = firstGroups(a.Folders), firstGroups(MostShared(a.Folders)), firstGroups(a.Types)
			as = append(as, a)
		}
		r.Stands = append(r.Stands, p)
	}
	if len(as) == 2 {
		m := ComparePaths(as[0], as[1])
		r.Match = &m
	}
	return r, nil
}

func firstGroups(g []Group) []Group { return g[:min(reportRows, len(g))] }

// SortExcluded stellt nicht gezählte Ausschlüsse voran: Windows und Program
// Files* erklären am ehesten, warum PCs wenig gemeinsam haben, und stünden
// mit 0 Byte sonst am Ende. Danach die größten.
func SortExcluded(l []protocol.BackupExcluded) {
	slices.SortStableFunc(l, func(a, b protocol.BackupExcluded) int {
		if a.NotCounted() != b.NotCounted() {
			if a.NotCounted() {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.Bytes, a.Bytes)
	})
}

var profileRe = regexp.MustCompile(`(?i)(\\Users\\)[^\\]+`)

// MaskProfiles ersetzt Namen von Profilen in Pfaden durch *.
func MaskProfiles(p string) string { return profileRe.ReplaceAllString(p, "${1}*") }

func reportPath(data, key string) string {
	return filepath.Join(data, "backup", reportDir, key+".json")
}

// SaveReport legt den Bericht ab und behält die neuesten MaxReports.
func SaveReport(data string, r Report) error {
	for i := range r.Stands {
		for j := range r.Stands[i].Excluded {
			r.Stands[i].Excluded[j].Label = MaskProfiles(r.Stands[i].Excluded[j].Label)
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := writeFile(reportPath(data, ReportKey(r.PCs)), b); err != nil {
		return err
	}
	list, err := Reports(data)
	if err != nil {
		return err
	}
	var errs []error
	for _, x := range list[min(MaxReports, len(list)):] {
		errs = append(errs, os.Remove(reportPath(data, x.Key)))
	}
	return errors.Join(errs...)
}

// LoadReport liest den Bericht zur Auswahl key. repo.ErrNotFound: keiner da.
func LoadReport(data, key string) (Report, error) {
	var r Report
	if !validKey(key) {
		return r, repo.ErrNotFound
	}
	b, err := os.ReadFile(reportPath(data, key))
	if errors.Is(err, os.ErrNotExist) {
		return r, repo.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

// validKey hält alles fern, was kein eigener Dateiname ist.
func validKey(key string) bool {
	if key == "alle" {
		return true
	}
	l := strings.Split(key, "+")
	for _, x := range l {
		if id, err := backup.ParseID(x); err != nil || id.String() != x {
			return false
		}
	}
	return len(l) <= 2
}

// ReportInfo nennt einen gespeicherten Bericht.
type ReportInfo struct {
	Key string
	PCs []string
	At  time.Time
}

// Reports sind die gespeicherten Berichte, neueste zuerst.
func Reports(data string) ([]ReportInfo, error) {
	entries, err := os.ReadDir(filepath.Join(data, "backup", reportDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ReportInfo
	for _, e := range entries {
		key, ok := strings.CutSuffix(e.Name(), ".json")
		fi, err := e.Info()
		if !ok || !validKey(key) || err != nil {
			continue
		}
		x := ReportInfo{Key: key, At: fi.ModTime()}
		if key != "alle" {
			x.PCs = strings.Split(key, "+")
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b ReportInfo) int { return b.At.Compare(a.At) })
	return out, nil
}
