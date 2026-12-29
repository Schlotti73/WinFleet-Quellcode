package backupjob

import (
	"sort"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Der Bericht ist Teil des Protokolls; der Server prüft ihn beim Abschluss.
type (
	Report       = protocol.BackupReport
	Count        = protocol.BackupCount
	Excluded     = protocol.BackupExcluded
	Skipped      = protocol.BackupSkipped
	MarkerReport = protocol.BackupMarker
	Growth       = protocol.BackupGrowth
)

const (
	SkipUnreadable = protocol.SkipUnreadable
	SkipEFS        = protocol.SkipEFS
	SkipReparse    = protocol.SkipReparse
	SkipBadName    = protocol.SkipBadName
	SkipLink       = protocol.SkipLink
	SkipHardlink   = protocol.SkipHardlink

	MarkerConfirmed = protocol.MarkerConfirmed
	MarkerPending   = protocol.MarkerPending
	MarkerInvalid   = protocol.MarkerInvalid
	MarkerMissing   = protocol.MarkerMissing

	MaxSkipped = protocol.MaxReportSkipped
	TopGrowth  = protocol.MaxReportTop
)

func cnt(files, bytes int64) Count { return Count{Files: files, Bytes: bytes} }

func addSkip(r *Report, s Skipped) {
	r.SkippedTotal++
	if len(r.Skipped) < MaxSkipped {
		r.Skipped = append(r.Skipped, s)
	}
}

// addGrowth merkt sich die Dateien mit dem größten Zuwachs.
func addGrowth(r *Report, g Growth) {
	if g.Uploaded <= 0 {
		return
	}
	if len(r.Top) == TopGrowth && r.Top[TopGrowth-1].Uploaded >= g.Uploaded {
		return
	}
	i := sort.Search(len(r.Top), func(i int) bool { return r.Top[i].Uploaded < g.Uploaded })
	r.Top = append(r.Top, Growth{})
	copy(r.Top[i+1:], r.Top[i:])
	r.Top[i] = g
	if len(r.Top) > TopGrowth {
		r.Top = r.Top[:TopGrowth]
	}
}

// addMSList hängt an eine Liste des Berichts an, höchstens bis zur Grenze.
func addList(l []string, s string, max int) []string {
	if len(l) >= max {
		return l
	}
	return append(l, s)
}
