package backupjob

import (
	"slices"
	"strings"
	"sync"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Progress ist der Stand eines Laufs für die Anzeige (E35). Der Lauf
// schreibt, der Dienst liest ihn für die Meldung an den Server.
type Progress struct {
	mu       sync.Mutex
	p        protocol.BackupProgress
	excluded bool // Defender-Ausnahme, auch wenn sie schon wieder weg ist
}

// SetDefenderExclusion vermerkt die Ausnahme von Defender (E37) für Anzeige
// und Bericht.
func (p *Progress) SetDefenderExclusion(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.p.DefenderExclusion = on
	p.excluded = p.excluded || on
}

func (p *Progress) wasExcluded() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.excluded
}

// Get liefert den Stand; Phase ist leer, solange der Lauf nicht begonnen hat.
func (p *Progress) Get() protocol.BackupProgress {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.p
}

func (p *Progress) update(f func(*protocol.BackupProgress)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	f(&p.p)
}

func (p *Progress) phase(phase, volume string) {
	p.update(func(b *protocol.BackupProgress) { b.Phase, b.Volume = phase, volume })
}

func (v Volume) progressName() string { return strings.TrimSuffix(v.display(nil), `\`) }

// doneBytes zählt gelesene Bytes einer Datei. Erledigt sind höchstens so
// viele, wie die Datei laut Ordner groß ist, denn so zählt auch count. Was
// der Lauf wegen fehlender Chunks erneut liest, war schon erledigt.
func (w *walker) doneBytes(it *item, n int64) {
	if it.mem != nil {
		return
	}
	add := int64(0)
	if !it.reread {
		add = min(n, it.size-it.counted)
		it.counted += add
	}
	w.j.Progress.update(func(b *protocol.BackupProgress) {
		b.Read += n
		b.Done.Bytes += add
	})
}

// doneFile schließt eine Datei ab, auch eine übernommene oder nicht lesbare.
func (w *walker) doneFile(it *item) {
	if it.mem != nil || it.done {
		return
	}
	it.done = true
	rest := it.size - it.counted
	it.counted = it.size
	w.j.Progress.update(func(b *protocol.BackupProgress) {
		b.Done.Files++
		b.Done.Bytes += rest
	})
}

// countAll zählt vor der ersten Sicherung, was der Lauf lesen wird, ohne eine
// Datei zu öffnen. Es entscheidet wie volume, subdir und file;
// TestCountMatchesRun hält beides zusammen.
func (w *walker) countAll(vols []Volume, ctxErr func() error) error {
	for _, v := range vols {
		if v.Files != nil {
			continue
		}
		w.j.Progress.phase(protocol.BackupPhaseCount, v.progressName())
		ents, err := w.j.FS.ReadDir(Join(v.Root))
		if err != nil || w.repoVolume(v, ents) || w.confirmedMarker(v, nil, ents) {
			continue
		}
		if _, ok := w.m.Volume(v.Drive); ok {
			continue
		}
		if err := w.countDir(v, nil, nil, ents, map[uint64]bool{}, ctxErr); err != nil {
			return err
		}
	}
	return nil
}

func (w *walker) countDir(v Volume, comps, lc []string, ents []Entry, links map[uint64]bool, ctxErr func() error) error {
	if err := ctxErr(); err != nil {
		return err
	}
	if err := w.stopped(); err != nil {
		return err
	}
	fileRules := w.m.FileRules(v.Drive, lc)
	var c protocol.BackupCount
	for _, e := range ents {
		if e.BadName || !validName(e.Name) {
			continue
		}
		lname := strings.ToLower(e.Name)
		if e.IsDir() {
			if e.Attr&AttrReparsePoint != 0 && !IsCloudTag(e.Tag) {
				continue
			}
			lcc := append(slices.Clip(lc), lname)
			if _, ok := w.m.Dir(v.Drive, lcc, SrcFixed, SrcMicrosoft); ok {
				continue
			}
			if _, ok := w.m.Dir(v.Drive, lcc, SrcRule, SrcRule); ok {
				continue
			}
			cc := append(slices.Clip(comps), e.Name)
			sub, err := w.j.FS.ReadDir(Join(v.Root, cc...))
			if err != nil || w.confirmedMarker(v, cc, sub) {
				continue
			}
			if err := w.countDir(v, cc, lcc, sub, links, ctxErr); err != nil {
				return err
			}
			continue
		}
		if _, ok := File(fileRules, lname); ok || classify(e) != fileRead {
			continue
		}
		if e.FileID != 0 {
			if links[e.FileID] {
				continue
			}
			links[e.FileID] = true
		}
		c.Add(cnt(1, e.Size))
	}
	w.j.Progress.update(func(b *protocol.BackupProgress) { b.Total.Add(c) })
	return nil
}

// fileClass sagt, was der Lauf mit einer Datei macht, die keine Regel
// ausnimmt.
type fileClass int

const (
	fileRead    fileClass = iota
	fileCloud             // nur in der Cloud oder ausgelagert
	fileLink              // Verknüpfung
	fileReparse           // unbekannte Art von Verweis
	fileEFS               // verschlüsselt, als SYSTEM nicht lesbar
)

func classify(e Entry) fileClass {
	// Nur in der Cloud oder ausgelagert: Lesen löste einen Download aus.
	// Auch ohne Reparse-Bit, denn Windows verbirgt Platzhalter vor
	// Prozessen, die sie nicht ausdrücklich sehen wollen (VM-Probe B2).
	if e.Attr&(AttrRecallOnAccess|AttrOffline) != 0 && (e.Attr&AttrReparsePoint == 0 || IsCloudTag(e.Tag)) {
		return fileCloud
	}
	if e.Attr&AttrReparsePoint != 0 {
		switch {
		case isLinkTag(e.Tag):
			return fileLink
		case IsCloudTag(e.Tag): // lokal vorhanden, normal lesen
		case e.Tag == TagWOF || e.Tag == TagDedup:
		default:
			return fileReparse
		}
	}
	if e.Attr&AttrEncrypted != 0 {
		return fileEFS
	}
	return fileRead
}

// repoVolume: Auf dem Volume liegt das Repository, es bleibt ganz weg.
func (w *walker) repoVolume(v Volume, ents []Entry) bool {
	return slices.Contains(w.j.Policy.RepoVolumes, v.GUID) && slices.ContainsFunc(ents, isRepoConfig)
}

func isRepoConfig(e Entry) bool { return !e.IsDir() && strings.EqualFold(e.Name, RepoConfig) }

func markerEntry(ents []Entry) *Entry {
	for i := range ents {
		if !ents[i].IsDir() && strings.EqualFold(ents[i].Name, MarkerName) {
			return &ents[i]
		}
	}
	return nil
}

// confirmedMarker: Eine bestätigte Markierung nimmt den Ordner aus. Anders
// als marker schreibt es nichts in den Bericht.
func (w *walker) confirmedMarker(v Volume, cc []string, ents []Entry) bool {
	me := markerEntry(ents)
	if me == nil {
		return false
	}
	_, sha, err := readMarker(w.j.FS, Join(v.Root, append(slices.Clip(cc), me.Name)...), me.Size)
	return err == nil && w.confirmed[markerKey{v.GUID, strings.ToLower(`\` + strings.Join(cc, `\`)), sha}]
}
