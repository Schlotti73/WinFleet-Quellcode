package web

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/notify"
)

// storageDisk ist eine Festplatte auf der Seite Speicher (E49).
type storageDisk struct {
	Name, Info      string
	State, Tone     string
	Missing         bool
	Seen            time.Time
	Temp, HoursText string
	Reads, Writes   string
	Access          []string // Meldungen von Windows über Zugriffe
}

// loadDisks liest die letzte Prüfung; die Platten selbst fragt die Seite
// nie, sonst hielte sie sie wach.
func (v *storageView) loadDisks(data string, now time.Time) error {
	d, err := backuprepo.LoadDisks(data)
	if err != nil {
		return err
	}
	v.DisksAt = d.At
	for _, x := range d.Disks {
		v.Disks = append(v.Disks, diskRow(x, now))
	}
	return nil
}

func diskRow(d backuprepo.Disk, now time.Time) storageDisk {
	info := []string{strings.Join(d.Uses, ", ")}
	if d.Size > 0 {
		info = append(info, size(d.Size))
	}
	if d.Bus != "" {
		info = append(info, d.Bus)
	}
	r := storageDisk{Name: d.Name, Info: strings.Join(info, " · "), Missing: d.Missing, Seen: d.Seen,
		State: "in Ordnung", Tone: "t-ok", Temp: "–", HoursText: "–", Reads: count(d.ReadErrors), Writes: count(d.WriteErrors)}
	problems := d.Problems(now)
	switch {
	case slices.ContainsFunc(problems, func(p notify.Problem) bool { return strings.HasPrefix(p.Key, "disk.bad.") }):
		r.State, r.Tone = "bald ersetzen", "t-err"
	case len(problems) > 0:
		r.State, r.Tone = "auffällig", "t-warn"
	case d.Health == "":
		r.State, r.Tone = "unbekannt", "t-off"
	}
	if d.Temperature != nil {
		r.Temp = fmt.Sprintf("%d °C", *d.Temperature)
	}
	if d.Hours != nil {
		r.HoursText = thousands(*d.Hours)
	}
	access := func(n int, last time.Time, what string) {
		if n > 0 && now.Sub(last) < backuprepo.DiskEventSpan {
			r.Access = append(r.Access, fmt.Sprintf("%d %s, zuletzt %s", n, what, last.Local().Format("02.01.2006 15:04")))
		}
	}
	access(d.Faults, d.LastFault, "gescheitert")
	access(d.Retries, d.LastRetry, "wiederholt")
	if d.Wear != nil && *d.Wear > 0 {
		r.Info += fmt.Sprintf(" · %d %% verbraucht", *d.Wear)
	}
	return r
}

func count(n *int64) string {
	if n == nil {
		return "–"
	}
	return thousands(*n)
}

// thousands schreibt 13631 als 13.631.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}
