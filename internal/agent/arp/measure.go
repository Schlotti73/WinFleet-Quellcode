package arp

import (
	"context"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Measure misst die Installationsordner der Programme ohne Größenangabe
// (E39). ids sind die Kennungen aus dem Inventar. Was in das Zeitlimit nicht
// passt, bleibt ohne Angabe; Gemessenes bleibt erhalten.
func (s *Software) Measure(ctx context.Context, ids []string) (protocol.MeasureData, error) {
	var d protocol.MeasureData
	all, err := s.Reg.List()
	if err != nil {
		return d, err
	}
	byID, exists := map[string]Entry{}, map[string]bool{}
	folders := make([]string, 0, len(all)) // jeder genannte Ordner, für „von mehreren genannt“
	for _, e := range all {
		byID[e.ID], exists[e.ID] = e, true
		if dir, ok := s.Folder(e.InstallLocation); ok {
			folders = append(folders, strings.ToLower(dir))
		}
	}
	end := time.Now().Add(or(s.MeasureLimit, DefaultMeasureLimit))
	stop := func() bool { return ctx.Err() != nil || !time.Now().Before(end) }
	seen := map[string]bool{}
	work := func() {
		for _, id := range ids {
			e, ok := byID[id]
			if !ok || seen[id] || e.Size > 0 {
				continue
			}
			seen[id] = true
			if _, ok := s.measuredSize(e); ok {
				continue
			}
			if strings.TrimSpace(e.InstallLocation) == "" {
				d.NoFolder++
				continue
			}
			dir, ok := s.Folder(e.InstallLocation)
			if !ok || shared(strings.ToLower(dir), folders) {
				d.Skipped++
				continue
			}
			if stop() {
				d.TimedOut = true
				return
			}
			n, err := s.Size(dir, stop)
			if stop() {
				d.TimedOut = true
				return
			}
			if err != nil {
				s.log().Info("Größe nicht gemessen", "eintrag", id, "err", err)
				d.Skipped++
				continue
			}
			s.mu.Lock()
			s.sizes[id] = measured{Version: e.Version, Size: n, At: s.now().UTC().Truncate(time.Second)}
			s.mu.Unlock()
			d.Measured++
		}
	}
	if s.Background != nil {
		s.Background(work)
	} else {
		work()
	}
	if ctx.Err() != nil {
		d.TimedOut = false
	}
	if d.Measured > 0 {
		if err := s.saveSizes(exists); err != nil {
			return d, err
		}
	}
	return d, ctx.Err()
}

// shared meldet, ob ein anderer Eintrag denselben Ordner, einen darin oder
// einen darüber nennt: Die Größe ließe sich dann keinem allein zuordnen.
// folders enthält auch den eigenen Eintrag.
func shared(dir string, folders []string) bool {
	n := 0
	for _, f := range folders {
		if f == dir || strings.HasPrefix(f, dir+`\`) || strings.HasPrefix(dir, f+`\`) {
			n++
		}
	}
	return n > 1
}
