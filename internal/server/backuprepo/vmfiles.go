package backuprepo

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Dateien einer VM in einem Stand (B6). winfleet-restore und das
// Webinterface nehmen dieselbe Auswahl, damit die Seite zeigt, was der
// Restore holt.

// VMScope sagt, welche Dateien einer VM gesucht sind.
type VMScope int

const (
	// VMRestore: alles, was ein Restore der VM braucht.
	VMRestore VMScope = iota
	// VMDisksOnly: nur die Festplatten, ohne die aktiven über dem Prüfpunkt
	// der Sicherung.
	VMDisksOnly
	// VMBundle: wie VMRestore, dazu die Beschreibung von WinFleet und die
	// verschlüsselten Guardian-Zertifikate des Hosts.
	VMBundle
)

// VMFile ist eine Datei einer VM im Stand.
type VMFile struct {
	Volume, Rel string // GUID des Volumes und Pfad darauf
	Item        Item
	Old         string // Pfad auf dem Host, leer bei Dateien, die er nicht nannte
}

// VMFiles sind die Dateien einer VM in einem Stand.
type VMFiles struct {
	Files []VMFile // nach Volume und Pfad
	// Missing und MissingRecovery sind Dateien der VM und des Prüfpunkts der
	// Sicherung, die nicht im Stand sind (Pfade auf dem Host).
	Missing, MissingRecovery []string
}

// IsVMDisk meldet Festplatten und ihre Prüfpunkte am Dateinamen.
func IsVMDisk(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".vhdx", ".avhdx", ".vhd", ".avhd", ".vhds":
		return true
	}
	return false
}

func placeKey(volume, rel string) string { return strings.ToLower(volume + "|" + rel) }

func splitWin(p string) (dir, base string) {
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

// FindVM sucht die Dateien der VM d im Stand snap.
func FindVM(ctx context.Context, s *repo.Store, snap repo.Snapshot, d *hyperv.Description, scope VMScope) (VMFiles, error) {
	var out VMFiles
	old := map[string]string{} // Ort im Stand → Pfad auf dem Host
	configDirs := map[string]bool{}
	recovery := map[string]bool{}
	if d.Recovery != nil {
		for _, f := range d.Recovery.Files {
			recovery[strings.ToLower(f)] = true
		}
	}
	for _, p := range d.Places {
		if scope == VMDisksOnly && (!IsVMDisk(p.Rel) || recovery[strings.ToLower(p.Path)]) {
			continue
		}
		old[placeKey(p.Volume, p.Rel)] = p.Path
		if !IsVMDisk(p.Rel) {
			dir, _ := splitWin(p.Rel)
			configDirs[placeKey(p.Volume, dir)] = true
		}
	}
	ids := []string{d.VM.ID}
	for _, c := range d.VM.Checkpoints {
		ids = append(ids, c.ID)
	}
	if d.Recovery != nil {
		ids = append(ids, d.Recovery.ID)
	}
	found := map[string]bool{}
	err := FindFiles(ctx, s, snap.PC, snap.ID, func(volume, rel string) bool {
		if volume == hyperv.VolumeGUID {
			return scope == VMBundle && (rel == hyperv.FileName(d.VM.ID) || d.VM.TPM && rel == hyperv.GuardianName)
		}
		if _, ok := old[placeKey(volume, rel)]; ok {
			return true
		}
		// Was seit der Beschreibung bis zum Snapshot dazukam, etwa .vmrs
		// einer VM, die gerade startete.
		dir, name := splitWin(rel)
		if !configDirs[placeKey(volume, dir)] {
			return false
		}
		name = strings.ToLower(name)
		return slices.ContainsFunc(ids, func(id string) bool { return strings.HasPrefix(name, id) })
	}, func(volume, rel string, it Item) {
		key := placeKey(volume, rel)
		if !found[key] {
			found[key] = true
			out.Files = append(out.Files, VMFile{Volume: volume, Rel: rel, Item: it, Old: old[key]})
		}
	})
	if err != nil {
		return out, err
	}
	slices.SortFunc(out.Files, func(a, b VMFile) int {
		return strings.Compare(placeKey(a.Volume, a.Rel), placeKey(b.Volume, b.Rel))
	})

	have := map[string]bool{} // Pfad auf dem Host
	for _, p := range d.Places {
		if found[placeKey(p.Volume, p.Rel)] {
			have[strings.ToLower(p.Path)] = true
		}
	}
	for _, f := range d.VM.Files {
		if (scope != VMDisksOnly || IsVMDisk(f)) && !have[strings.ToLower(f)] {
			out.Missing = append(out.Missing, f)
		}
	}
	if d.Recovery != nil && scope != VMDisksOnly {
		for _, f := range d.Recovery.Files {
			if !have[strings.ToLower(f)] {
				out.MissingRecovery = append(out.MissingRecovery, f)
			}
		}
	}
	return out, nil
}

// ReadVM liest die Beschreibung der VM id aus einem Stand und sucht ihre
// Dateien; ErrNoVM, wenn der Stand sie nicht beschreibt.
func ReadVM(ctx context.Context, s *repo.Store, pc, snap backup.ID, id string) (VMs, *hyperv.Description, VMFiles, error) {
	vms, err := ReadVMs(ctx, s, pc, snap)
	if err != nil {
		return vms, nil, VMFiles{}, err
	}
	d, err := vms.Find(id)
	if err != nil {
		return vms, nil, VMFiles{}, err
	}
	files, err := FindVM(ctx, s, vms.Snapshot, d, VMBundle)
	return vms, d, files, err
}
