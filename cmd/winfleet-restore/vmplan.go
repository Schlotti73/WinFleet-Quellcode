package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
)

// Ordner einer VM, wie Hyper-V sie beim Export anlegt; so findet der Import
// Konfiguration, Prüfpunkte und Festplatten.
const (
	dirConfig    = "Virtual Machines"
	dirSnapshots = "Snapshots"
	dirDisks     = "Virtual Hard Disks"
)

// vmFile ist eine Datei der VM: im Stand, auf dem alten Host und im Ziel.
type vmFile struct {
	Item backuprepo.Item
	Old  string // Pfad auf dem alten Host, leer bei Dateien, die er nicht nannte
	New  string // Pfad unter dem Zielordner
}

// vmPlan sagt, welche Dateien wohin kommen.
type vmPlan struct {
	Files  []vmFile
	Config string // .vmcx unter dem Zielordner, leer ohne
	// Missing sind Dateien der VM, die nicht im Stand sind; Disks davon
	// solche, ohne die sie nicht startet.
	Missing, MissingDisks []string
	// MissingRecovery sind fehlende Dateien des Prüfpunkts der Sicherung; ohne
	// sie geht nur der Neuaufbau.
	MissingRecovery []string
	Size            int64
}

func (p *vmPlan) byOld() map[string]string {
	m := map[string]string{}
	for _, f := range p.Files {
		if f.Old != "" {
			m[strings.ToLower(f.Old)] = f.New
		}
	}
	return m
}

// under liefert den Pfad unterhalb des Ordners name, etwa von
// VMs\Virtual Machines\x.vmcx und Virtual Machines: x.vmcx.
func under(rel, name string) (string, bool) {
	i := strings.LastIndex(strings.ToLower(`\`+rel), strings.ToLower(`\`+name+`\`))
	if i < 0 {
		return "", false
	}
	return rel[i+len(name)+1:], true
}

func winDir(p string) string {
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[:i]
	}
	return ""
}

func winBase(p string) string { return p[strings.LastIndexByte(p, '\\')+1:] }

// commonDir ist der tiefste gemeinsame Ordner aller Pfade.
func commonDir(rels []string) string {
	common := strings.Split(winDir(rels[0]), `\`)
	for _, r := range rels[1:] {
		parts := strings.Split(winDir(r), `\`)
		n := 0
		for n < len(common) && n < len(parts) && strings.EqualFold(common[n], parts[n]) {
			n++
		}
		common = common[:n]
	}
	return strings.Join(common, `\`)
}

// safeRel macht aus einem Pfad im Stand einen, der unter dem Ziel bleibt.
func safeRel(rel string) string {
	parts := strings.Split(rel, `\`)
	for i := range parts {
		parts[i] = manifest.SafeName(parts[i])
	}
	return filepath.Join(parts...)
}

// planVM sucht die Dateien der VM im Stand. disksOnly lässt alles außer den
// Festplatten weg (vm-files), auch die aktiven über dem Prüfpunkt der
// Sicherung.
func planVM(ctx context.Context, s *repo.Store, snap repo.Snapshot, d *hyperv.Description, disksOnly bool) (*vmPlan, error) {
	scope := backuprepo.VMRestore
	if disksOnly {
		scope = backuprepo.VMDisksOnly
	}
	hits, err := backuprepo.FindVM(ctx, s, snap, d, scope)
	if err != nil {
		return nil, err
	}
	p := &vmPlan{Missing: hits.Missing, MissingRecovery: hits.MissingRecovery}
	for _, x := range d.VM.Disks {
		for _, i := range x.Chain {
			if slices.Contains(p.Missing, i.Path) && !slices.Contains(p.MissingDisks, i.Path) {
				p.MissingDisks = append(p.MissingDisks, i.Path)
			}
		}
	}

	disks := map[string][]string{} // je Volume
	for _, h := range hits.Files {
		if backuprepo.IsVMDisk(h.Rel) {
			disks[h.Volume] = append(disks[h.Volume], h.Rel)
		}
	}
	volumes := make([]string, 0, len(disks))
	for v := range disks {
		volumes = append(volumes, v)
	}
	slices.Sort(volumes)
	used := map[string]bool{}
	for _, h := range hits.Files {
		var to string
		if backuprepo.IsVMDisk(h.Rel) {
			// Der Ordner bleibt wie auf dem Host, ab dem gemeinsamen Teil: Eine
			// AVHDX findet ihren Vorgänger über den Pfad relativ zu sich.
			rel := h.Rel
			if c := commonDir(disks[h.Volume]); c != "" {
				rel = rel[len(c)+1:]
			}
			to = filepath.Join(dirDisks, safeRel(rel))
			if len(volumes) > 1 {
				to = filepath.Join(dirDisks, fmt.Sprintf("Laufwerk %d", slices.Index(volumes, h.Volume)+1), safeRel(rel))
			}
		} else if r, ok := under(h.Rel, dirSnapshots); ok {
			to = filepath.Join(dirSnapshots, safeRel(r))
		} else if r, ok := under(h.Rel, dirConfig); ok {
			to = filepath.Join(dirConfig, safeRel(r))
		} else {
			to = filepath.Join(dirConfig, safeRel(winBase(h.Rel)))
		}
		if low := strings.ToLower(to); used[low] {
			return nil, fmt.Errorf("%s gibt es für diese VM doppelt", to)
		} else {
			used[low] = true
		}
		if strings.EqualFold(to, filepath.Join(dirConfig, d.VM.ID+".vmcx")) {
			p.Config = to
		}
		p.Files = append(p.Files, vmFile{Item: h.Item, Old: h.Old, New: to})
		p.Size += h.Item.Size
	}
	if len(p.Files) == 0 {
		return nil, errors.New("keine Datei dieser VM ist im Stand")
	}
	return p, nil
}
