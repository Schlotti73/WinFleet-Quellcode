package backuprepo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// VMs sind die Beschreibungen eines Hyper-V-Hosts in einem Stand (S6).
type VMs struct {
	Snapshot repo.Snapshot
	List     []*hyperv.Description // nach Name
	// Guardian ist nil, wenn der Stand keine Zertifikate hat. Lesen lässt es
	// sich nur mit dem Wiederherstellungscode (I24).
	Guardian *hyperv.Guardian
	// Bad nennt Dateien, die sich nicht lesen ließen.
	Bad []string
}

// ReadVMs liest die Beschreibungen aus dem Volume Hyper-V; ohne dieses
// Volume ist die Liste leer.
func ReadVMs(ctx context.Context, s *repo.Store, pc, id backup.ID) (VMs, error) {
	var out VMs
	var vol uint64
	var items []manifest.Entry
	snap, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		switch {
		case e.Kind == manifest.Volume && e.Name == hyperv.VolumeGUID:
			vol = e.ID
		case vol != 0 && e.Kind == manifest.File && e.Parent == vol:
			if len(items) <= hyperv.MaxVMs {
				items = append(items, e)
			}
		}
		return nil
	})
	out.Snapshot = snap
	if err != nil {
		return out, err
	}
	for _, e := range items {
		r := s.Open(ctx, e.Chunks)
		_, isVM := hyperv.ParseFileName(e.Name)
		switch {
		case isVM:
			d, err := hyperv.Parse(r)
			if err != nil {
				out.Bad = append(out.Bad, e.Name+": "+err.Error())
				continue
			}
			if hyperv.FileName(d.VM.ID) != e.Name {
				out.Bad = append(out.Bad, e.Name+": beschreibt eine andere VM")
				continue
			}
			out.List = append(out.List, d)
		case e.Name == hyperv.GuardianName:
			b, err := io.ReadAll(io.LimitReader(r, hyperv.MaxFile+1))
			if err == nil {
				out.Guardian, err = hyperv.ParseGuardian(b)
			}
			if err != nil {
				out.Guardian = nil
				out.Bad = append(out.Bad, e.Name+": "+err.Error())
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	slices.SortFunc(out.List, func(a, b *hyperv.Description) int {
		if c := strings.Compare(strings.ToLower(a.VM.Name), strings.ToLower(b.VM.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.VM.ID, b.VM.ID)
	})
	return out, nil
}

// ErrNoVM: Diese VM gibt es im Stand nicht.
var ErrNoVM = errors.New("VM im Stand nicht gefunden")

// Find sucht eine VM nach ID oder Name.
func (v VMs) Find(key string) (*hyperv.Description, error) {
	var hit []*hyperv.Description
	for _, d := range v.List {
		if strings.EqualFold(d.VM.ID, key) {
			return d, nil
		}
		if strings.EqualFold(d.VM.Name, key) {
			hit = append(hit, d)
		}
	}
	switch len(hit) {
	case 0:
		return nil, fmt.Errorf("%w: %s", ErrNoVM, key)
	case 1:
		return hit[0], nil
	}
	return nil, fmt.Errorf("%d VMs heißen %s; bitte die ID angeben", len(hit), key)
}

// FindFiles liefert die Dateien eines Stands, für die keep zusagt. keep
// bekommt die GUID des Volumes und den Pfad darauf; Item.Path beginnt mit der
// Bezeichnung des Volumes, wie beim Durchsuchen.
func FindFiles(ctx context.Context, s *repo.Store, pc, id backup.ID, keep func(volume, rel string) bool, fn func(volume, rel string, it Item)) error {
	type dir struct{ volume, label, rel string }
	dirs := map[uint64]dir{}
	fs := files{}
	_, err := readSnapshot(ctx, s, pc, id, func(e manifest.Entry) error {
		if e.Kind == manifest.Volume {
			dirs[e.ID] = dir{volume: e.Name, label: VolumeName(e)}
			return nil
		}
		p, ok := dirs[e.Parent]
		if !ok {
			return nil
		}
		rel := e.Name
		if p.rel != "" {
			rel = p.rel + `\` + e.Name
		}
		if e.IsContainer() {
			dirs[e.ID] = dir{p.volume, p.label, rel}
			return nil
		}
		fs.note(e)
		if (e.Kind == manifest.File || e.Kind == manifest.Hardlink) && keep(p.volume, rel) {
			if fs.resolve(&e) {
				fn(p.volume, rel, Item{Entry: e, Path: p.label + `\` + rel})
			}
		}
		return nil
	})
	return err
}
