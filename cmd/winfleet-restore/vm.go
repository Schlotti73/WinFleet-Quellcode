package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// VMs aus einem Stand (B6, S6): auflisten, auf diesem Hyper-V-Host
// importieren, Festplatten schreibgeschützt einhängen.

//go:embed vm.ps1
var vmScript string

// readVMs liest die VMs des Stands rest[0] und, falls genannt, eine davon.
func readVMs(ctx context.Context, s *repo.Store, rest []string) (backuprepo.VMs, *hyperv.Description, error) {
	id, err := backup.ParseID(rest[0])
	if err != nil {
		return backuprepo.VMs{}, nil, fmt.Errorf("Stand: %w", err)
	}
	snap, err := s.Repo.ReadSnapshot(id)
	if err != nil {
		return backuprepo.VMs{}, nil, fmt.Errorf("Stand %s: %w", id, err)
	}
	v, err := backuprepo.ReadVMs(ctx, s, snap.PC, id)
	if err != nil || len(rest) < 2 {
		return v, nil, err
	}
	d, err := v.Find(rest[1])
	return v, d, err
}

func listVMs(ctx context.Context, s *repo.Store, rest []string, w io.Writer) error {
	v, _, err := readVMs(ctx, s, rest)
	if err != nil {
		return err
	}
	for _, b := range v.Bad {
		fmt.Fprintln(w, "nicht lesbar:", b)
	}
	if len(v.List) == 0 {
		fmt.Fprintln(w, "Keine VMs in diesem Stand.")
		return nil
	}
	h := v.List[0].Host
	fmt.Fprintf(w, "Host %s, %s, Hyper-V bis Version %s, Stand vom %s\n", h.Name, h.Processor, h.Version, v.Snapshot.Created.Local().Format("02.01.2006 15:04"))
	if v.Guardian != nil {
		fmt.Fprintln(w, "Guardian-Zertifikate für VMs mit vTPM liegen im Stand.")
	}
	for _, d := range v.List {
		m := &d.VM
		fmt.Fprintf(w, "\n%s\n  ID           %s\n  Art          Generation %d, Version %s, %d Prozessoren, %s\n", m.Name, m.ID, m.Generation, m.Version, m.Processors, m.Memory.Text())
		fmt.Fprintf(w, "  Festplatten  %s\n", hyperv.ConsistencyText(d.Consistency))
		if d.Reason != "" {
			fmt.Fprintf(w, "               %s\n", hyperv.ReasonText(d.Reason))
		}
		for _, x := range m.Disks {
			note := ""
			if x.PassThrough {
				note = " (durchgereichte Platte, nicht im Stand)"
			}
			fmt.Fprintf(w, "    %s %d:%d  %s%s\n", x.Controller, x.Number, x.Location, x.Path, note)
		}
		if m.TPM {
			fmt.Fprintln(w, "  vTPM         ja")
		}
		if len(m.Checkpoints) > 0 {
			fmt.Fprintf(w, "  Prüfpunkte   %d\n", len(m.Checkpoints))
		}
	}
	return nil
}

// Eingaben und Ausgaben von vm.ps1.
type (
	scriptDisk struct {
		Controller string   `json:"controller"`
		Number     int      `json:"number"`
		Location   int      `json:"location"`
		Path       string   `json:"path"`
		Chain      []string `json:"chain"`
	}
	scriptChain struct {
		Chain []string `json:"chain"`
	}
	scriptPath struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	scriptInput struct {
		Action      string       `json:"action"`
		ID          string       `json:"id"`
		Thumbprints []string     `json:"thumbprints"`
		Dir         string       `json:"dir"`
		VMCX        string       `json:"vmcx"`
		VM          *hyperv.VM   `json:"vm"`
		KeepState   bool         `json:"keep_state"`
		Rebuild     bool         `json:"rebuild"`
		Disks       []scriptDisk `json:"disks"`
		// Recovery ist der Prüfpunkt der Sicherung, Active die Festplatten
		// darüber, wie sie in der Konfiguration im Stand stehen.
		Recovery    string        `json:"recovery"`
		Active      []scriptDisk  `json:"active_disks"`
		Chains      []scriptChain `json:"checkpoint_chains"`
		Paths       []scriptPath  `json:"paths"`
		PFX         []byte        `json:"pfx"`
		PFXPassword string        `json:"pfx_password"`
		Images      []string      `json:"images"`
	}
	hostCheck struct {
		Versions  []string `json:"versions"`
		Default   string   `json:"default"`
		Processor string   `json:"processor"`
		Exists    bool     `json:"exists"`
		Missing   []string `json:"missing_certificates"`
	}
	importResult struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Method      string   `json:"method"`
		Saved       bool     `json:"saved"`
		Disks       []string `json:"disks"`
		Checkpoints int      `json:"checkpoints"`
	}
	mountResult struct {
		Images []struct {
			Image   string `json:"image"`
			Volumes []struct {
				Letter string `json:"letter"`
				Label  string `json:"label"`
				FS     string `json:"fs"`
				Size   int64  `json:"size"`
			} `json:"volumes"`
		} `json:"images"`
	}
)

// scriptFunc führt vm.ps1 aus; Tests ersetzen es.
type scriptFunc func(ctx context.Context, in scriptInput, out any, stderr io.Writer) (notes []string, err error)

var runScript scriptFunc = runVMScript

// checkTarget: Der Zielordner fehlt oder ist leer.
func checkTarget(to string) (string, error) {
	abs, err := filepath.Abs(to)
	if err != nil {
		return "", err
	}
	if ents, err := os.ReadDir(abs); err == nil && len(ents) > 0 {
		return "", fmt.Errorf("%w: %s", backuprepo.ErrTargetNotEmpty, abs)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return abs, nil
}

// copyVM schreibt die Dateien nach dir, lesbar nur für SYSTEM,
// Administratoren und dieses Konto.
func copyVM(ctx context.Context, s *repo.Store, p *vmPlan, dir string, w io.Writer) error {
	if err := datadir.Protect(dir); err != nil {
		return err
	}
	if free, ok := freeSpace(dir); ok && free < uint64(p.Size) {
		return fmt.Errorf("zu wenig Platz in %s: %s frei, %s nötig", dir, sizeText(int64(free)), sizeText(p.Size))
	}
	for i, f := range p.Files {
		dst := filepath.Join(dir, f.New)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		fmt.Fprintf(w, "[%d/%d] %s (%s)\n", i+1, len(p.Files), f.New, sizeText(f.Item.Size))
		if _, err := backuprepo.ExtractFile(ctx, s, dst, f.Item); err != nil {
			return fmt.Errorf("%s: %w", f.New, err)
		}
	}
	return nil
}

// scriptDisks liefert Festplatten und Ketten mit den neuen Pfaden.
func scriptDisks(d *hyperv.Description, p *vmPlan, dir string) (disks []scriptDisk, chains []scriptChain, paths []scriptPath) {
	chains, paths = []scriptChain{}, []scriptPath{}
	byOld := p.byOld()
	disks = newDisks(d.VM.Disks, p, dir)
	to := func(old string) (string, bool) {
		n, ok := byOld[strings.ToLower(old)]
		return filepath.Join(dir, n), ok
	}
	parent := map[string]string{}
	for _, x := range d.VM.Disks {
		for _, i := range x.Chain {
			if i.Parent != "" {
				parent[strings.ToLower(i.Path)] = i.Parent
			}
		}
	}
	// Festplatten von Prüfpunkten neben der aktiven Kette; ihre Vorgänger
	// stehen nur für Teile der aktiven Kette fest.
	for _, c := range d.VM.Checkpoints {
		for _, old := range c.Disks {
			var ch []string
			for next := old; next != "" && len(ch) < 256; next = parent[strings.ToLower(next)] {
				if n, ok := to(next); ok {
					ch = append(ch, n)
				}
			}
			if len(ch) > 1 {
				chains = append(chains, scriptChain{ch})
			}
		}
	}
	for _, f := range p.Files {
		if f.Old != "" {
			paths = append(paths, scriptPath{f.Old, filepath.Join(dir, f.New)})
		}
	}
	return disks, chains, paths
}

// newDisks sind Festplatten mit ihrer Kette am neuen Ort.
func newDisks(l []hyperv.Disk, p *vmPlan, dir string) []scriptDisk {
	out := []scriptDisk{}
	byOld := p.byOld()
	for _, x := range l {
		n, ok := byOld[strings.ToLower(x.Path)]
		if x.PassThrough || !ok {
			continue
		}
		sd := scriptDisk{Controller: x.Controller, Number: x.Number, Location: x.Location, Path: filepath.Join(dir, n), Chain: []string{}}
		for _, i := range x.Chain {
			if c, ok := byOld[strings.ToLower(i.Path)]; ok {
				sd.Chain = append(sd.Chain, filepath.Join(dir, c))
			}
		}
		out = append(out, sd)
	}
	return out
}

func missingDisksError(p *vmPlan) error {
	return fmt.Errorf("im Stand fehlen Festplatten der VM: %s. Der Bericht des Laufs im PC-Detail nennt den Grund", strings.Join(p.MissingDisks, ", "))
}

// importVM holt eine VM auf diesen Hyper-V-Host.
func importVM(ctx context.Context, s *repo.Store, code string, rest []string, to string, rebuild bool, stdout, stderr io.Writer) error {
	dir, err := checkTarget(to)
	if err != nil {
		return err
	}
	vms, d, err := readVMs(ctx, s, rest)
	if err != nil {
		return err
	}
	p, err := planVM(ctx, s, vms.Snapshot, d, false)
	if err != nil {
		return err
	}
	if len(p.MissingDisks) > 0 {
		return missingDisksError(p)
	}
	in := scriptInput{Action: "check", ID: d.VM.ID, Thumbprints: []string{}}
	if d.VM.TPM && vms.Guardian != nil && !rebuild {
		for _, c := range vms.Guardian.Certificates {
			in.Thumbprints = append(in.Thumbprints, c.Thumbprint)
		}
	}
	// Erst den Host prüfen, dann lange kopieren.
	var host hostCheck
	if _, err := runScript(ctx, in, &host, stderr); err != nil {
		return err
	}
	var warn []string
	if host.Exists && !rebuild {
		return fmt.Errorf("die VM %s (%s) gibt es auf diesem Host schon. Entweder dort zuerst entfernen oder mit -rebuild als neue VM aufbauen", d.VM.Name, d.VM.ID)
	}
	if !rebuild && p.Config == "" {
		rebuild = true
		warn = append(warn, "Die Konfigurationsdatei (.vmcx) fehlt im Stand; die VM wird aus der Beschreibung aufgebaut.")
	}
	if !rebuild && len(host.Versions) > 0 && !slices.Contains(host.Versions, d.VM.Version) {
		rebuild = true
		warn = append(warn, fmt.Sprintf("Dieser Host kennt die Konfigurationsversion %s nicht; die VM wird aus der Beschreibung aufgebaut.", d.VM.Version))
	}
	if !rebuild && len(p.MissingRecovery) > 0 {
		rebuild = true
		warn = append(warn, "Im Stand fehlen Dateien des Prüfpunkts der Sicherung; die VM wird aus der Beschreibung aufgebaut: "+strings.Join(p.MissingRecovery, ", "))
	}
	in.Action, in.Dir, in.VM, in.Rebuild = "import", dir, &d.VM, rebuild
	if p.Config != "" {
		in.VMCX = filepath.Join(dir, p.Config)
	}
	if d.Consistency == hyperv.ConsistencySaved {
		in.KeepState = host.Processor == d.Host.Processor
		if !in.KeepState || rebuild {
			warn = append(warn, fmt.Sprintf("Der gespeicherte Zustand der VM kommt nicht mit (alter Host: %s, dieser: %s); sie startet frisch.", d.Host.Processor, host.Processor))
		}
	}
	for _, x := range d.VM.Disks {
		if x.PassThrough {
			warn = append(warn, fmt.Sprintf("Die durchgereichte Platte an %s %d:%d (%s) ist nicht im Stand.", x.Controller, x.Number, x.Location, x.Path))
		}
	}
	for _, x := range d.VM.Devices {
		warn = append(warn, "Durchgereichtes Gerät kommt nicht mit: "+x)
	}
	for _, x := range p.Missing {
		warn = append(warn, "Nicht im Stand: "+x)
	}
	if d.Consistency == hyperv.ConsistencyCrash {
		warn = append(warn, "Die Festplatten sind wie nach einem Stromausfall. "+hyperv.ReasonText(d.Reason))
	}
	if len(host.Missing) > 0 {
		priv, err := s.Repo.GuardianPrivate(code)
		if err != nil {
			return fmt.Errorf("Guardian-Zertifikate: %w", err)
		}
		sec, err := vms.Guardian.Open(priv)
		if err != nil {
			return err
		}
		in.PFX, in.PFXPassword = sec.PFX, sec.Password
	} else if d.VM.TPM && vms.Guardian == nil && !rebuild {
		warn = append(warn, "Der Stand enthält keine Guardian-Zertifikate. Die VM startet mit ihrem vTPM nur auf dem alten Host; sonst hilft -rebuild mit einem neuen, leeren vTPM.")
	}

	start := time.Now()
	if err := copyVM(ctx, s, p, dir, stderr); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d Dateien, %s nach %s in %s\n", len(p.Files), sizeText(p.Size), dir, time.Since(start).Round(time.Second))
	in.Disks, in.Chains, in.Paths = scriptDisks(d, p, dir)
	in.Active = []scriptDisk{}
	if d.Recovery != nil {
		in.Recovery, in.Active = d.Recovery.ID, newDisks(d.Recovery.Disks, p, dir)
	}
	var res importResult
	notes, err := runScript(ctx, in, &res, stderr)
	for _, n := range append(warn, notes...) {
		fmt.Fprintln(stdout, "Hinweis:", n)
	}
	if err != nil {
		return fmt.Errorf("%w. Die Dateien der VM liegen vollständig in %s", err, dir)
	}
	how := "importiert"
	if res.Method == "rebuild" {
		how = "aus der Beschreibung neu aufgebaut"
	}
	fmt.Fprintf(stdout, "VM „%s“ %s, ID %s. Sie läuft aus %s und ist noch nicht gestartet.\n", res.Name, how, res.ID, dir)
	return nil
}

// mountVM kopiert die Festplatten einer VM und hängt sie schreibgeschützt
// ein, bis jemand die Eingabetaste drückt.
func mountVM(ctx context.Context, s *repo.Store, rest []string, to string, wait func(context.Context) error, stdout, stderr io.Writer) error {
	dir, err := checkTarget(to)
	if err != nil {
		return err
	}
	vms, d, err := readVMs(ctx, s, rest)
	if err != nil {
		return err
	}
	p, err := planVM(ctx, s, vms.Snapshot, d, true)
	if err != nil {
		return err
	}
	if len(p.MissingDisks) > 0 {
		return missingDisksError(p)
	}
	if err := copyVM(ctx, s, p, dir, stderr); err != nil {
		return err
	}
	disks, _, _ := scriptDisks(d, p, dir)
	in := scriptInput{Action: "mount", Images: []string{}}
	for _, x := range disks {
		in.Images = append(in.Images, x.Path)
	}
	var res mountResult
	notes, err := runScript(ctx, in, &res, stderr)
	defer func() {
		// Auch nach Strg+C aushängen.
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		in.Action = "dismount"
		n, err := runScript(c, in, &struct{}{}, stderr)
		if err != nil {
			n = append(n, "Aushängen: "+err.Error())
		}
		for _, x := range n {
			fmt.Fprintln(stderr, "Hinweis:", x)
		}
		fmt.Fprintf(stdout, "Festplatten ausgehängt. Die Kopien liegen noch in %s und können gelöscht werden.\n", dir)
	}()
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Fprintln(stdout, "Hinweis:", n)
	}
	for _, i := range res.Images {
		fmt.Fprintln(stdout, filepath.Base(i.Image))
		if len(i.Volumes) == 0 {
			fmt.Fprintln(stdout, "  keine lesbaren Laufwerke")
		}
		for _, v := range i.Volumes {
			fs := v.FS
			if fs == "" {
				fs = "kein lesbares Dateisystem, vielleicht BitLocker: im Explorer mit dem Wiederherstellungsschlüssel entsperren"
			}
			fmt.Fprintf(stdout, "  %s:\\  %s  %s  %s\n", v.Letter, sizeText(v.Size), fs, v.Label)
		}
	}
	fmt.Fprintln(stdout, "Dateien jetzt herauskopieren. Eingabetaste hängt die Festplatten wieder aus.")
	return wait(ctx)
}
