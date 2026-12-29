package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Virtuelle Maschinen (E47): Jede VM steht mit ihrem Namen da, dazu alle
// Stände, die sie enthalten, und alle ihre Dateien gebündelt, gleich in
// welchen Ordnern des Hosts sie liegen. Namen, Zustand und Größe je Stand
// kommen aus dem Bericht des Laufs; nur die Seite einer VM liest das
// Repository.

// vmReports merkt sich den Teil über VMs je Lauf. Der Bericht eines
// abgeschlossenen Laufs ändert sich nicht mehr.
type vmReports struct {
	mu sync.Mutex
	m  map[string]*protocol.BackupHyperV // nil: ein Lauf ohne VMs
}

func (s *Server) runVMs(ctx context.Context, run string) (*protocol.BackupHyperV, error) {
	s.vmRuns.mu.Lock()
	h, ok := s.vmRuns.m[run]
	s.vmRuns.mu.Unlock()
	if ok {
		return h, nil
	}
	raw, err := s.Store.BackupRunHyperV(ctx, run)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		h = &protocol.BackupHyperV{}
		if err := json.Unmarshal(raw, h); err != nil {
			s.Log.Warn("Bericht über VMs unlesbar", "lauf", run, "err", err)
			h = nil
		}
	}
	s.vmRuns.mu.Lock()
	defer s.vmRuns.mu.Unlock()
	if s.vmRuns.m == nil {
		s.vmRuns.m = map[string]*protocol.BackupHyperV{}
	}
	s.vmRuns.m[run] = h
	return h, nil
}

// vmStatus ist eine VM in einem Stand in einem Wort.
type vmStatus struct {
	protocol.BackupVM
}

// OnlyInfo: Vom Stand gibt es nur die Beschreibung, keine Datei der VM.
func (v vmStatus) OnlyInfo() bool { return v.Files == 0 && v.MissingTotal > 0 }

// Complete: Alle Dateien der VM sind im Stand.
func (v vmStatus) Complete() bool { return v.Files > 0 && v.MissingTotal == 0 }

func (v vmStatus) Text() string {
	switch {
	case v.OnlyInfo():
		return "nur Beschreibung"
	case v.MissingTotal > 0:
		return "unvollständig"
	}
	return hyperv.ConsistencyText(v.Consistency)
}

func (v vmStatus) Tone() string {
	switch {
	case v.OnlyInfo():
		return "t-off"
	case v.MissingTotal > 0:
		return "t-err"
	case v.Consistency == hyperv.ConsistencyCrash:
		return "t-warn"
	}
	return "t-ok"
}

// Why erklärt Text, wenn etwas zu tun ist.
func (v vmStatus) Why() string {
	switch {
	case v.OnlyInfo():
		return "Ihre Dateien sind nicht im Stand, meist wegen eines Ausschlusses."
	case v.MissingTotal == 1:
		return "1 Datei fehlt im Stand."
	case v.MissingTotal > 0:
		return fmt.Sprintf("%d Dateien fehlen im Stand.", v.MissingTotal)
	}
	return hyperv.ReasonText(v.Reason)
}

// vmPoint ist ein Stand, der eine VM enthält.
type vmPoint struct {
	vmStatus
	Snapshot string
	At       time.Time
	Href     string
	Current  bool
}

// vmObject ist eine VM mit ihren Ständen, neueste zuerst.
type vmObject struct {
	ID, Name       string
	HostID, Host   string
	Points         []vmPoint
	Gone           bool // nicht im neuesten Stand des Hosts
	CompletePoints int
}

// Last ist der neueste Stand mit der VM.
func (o vmObject) Last() vmPoint { return o.Points[0] }

func vmURL(pc, snap, vm string) string { return "/pcs/" + pc + "/stand/" + snap + "/vms/" + vm }

// vmObjects sammelt die VMs aus den Ständen snaps (älteste zuerst). pc ist
// der PC in den Adressen, runs sind die Läufe zu den Ständen.
func (s *Server) vmObjects(ctx context.Context, pc string, snaps []snapInfo, runs []store.DoneBackupRun) ([]vmObject, error) {
	bySnap := map[string]string{}
	for _, r := range runs {
		bySnap[r.Snapshot] = r.ID
	}
	at := map[string]int{}
	var out []vmObject
	for i := len(snaps) - 1; i >= 0; i-- {
		id := snaps[i].ID.String()
		run, ok := bySnap[id]
		if !ok {
			continue
		}
		h, err := s.runVMs(ctx, run)
		if err != nil {
			return nil, err
		}
		if h == nil {
			continue
		}
		for _, v := range h.VMs {
			n, ok := at[v.ID]
			if !ok {
				// Der neueste Name gilt; eine umbenannte VM behält ihre Stände.
				n = len(out)
				at[v.ID] = n
				out = append(out, vmObject{ID: v.ID, Name: v.Name, HostID: pc, Gone: i != len(snaps)-1})
			}
			p := vmPoint{vmStatus: vmStatus{v}, Snapshot: id, At: snaps[i].Created, Href: vmURL(pc, id, v.ID)}
			out[n].Points = append(out[n].Points, p)
			if p.Complete() {
				out[n].CompletePoints++
			}
		}
	}
	sortVMs(out)
	return out, nil
}

func sortVMs(l []vmObject) {
	slices.SortFunc(l, func(a, b vmObject) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		if c := strings.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// allVMs sammelt die VMs aller Hosts für die Seite Sicherung, ohne das
// Repository zu öffnen: Welche Stände es gibt, sagt der Index der
// Dateinamen. Ohne ihn, oder solange er die Stände eines PCs noch einliest,
// zählt nur dessen letzter Lauf, und counted ist falsch.
func (s *Server) allVMs(ctx context.Context, agents []store.Agent) (out []vmObject, counted bool, err error) {
	runs, err := s.Store.DoneBackupRuns(ctx, "")
	if err != nil || len(runs) == 0 {
		return nil, true, err
	}
	byPC := map[string][]store.DoneBackupRun{}
	for _, r := range runs {
		byPC[r.AgentID] = append(byPC[r.AgentID], r)
	}
	x, waiting := s.files(ctx), 0
	if x != nil {
		defer x.Close()
		if _, waiting, err = x.Next(ctx); err != nil {
			return nil, false, err
		}
	}
	counted = true
	for _, a := range agents {
		l := byPC[a.ID]
		owner, err := backup.ParseID(a.ID)
		if len(l) == 0 || err != nil {
			continue
		}
		var snaps []snapInfo
		if x != nil {
			have, err := x.Snaps(ctx, owner)
			if err != nil {
				return nil, false, err
			}
			for _, p := range have {
				snaps = append(snaps, snapInfo{p.ID, p.Created, p.Files, p.Size})
			}
		}
		if id, err := backup.ParseID(l[0].Snapshot); err == nil && len(snaps) == 0 && (x == nil || waiting > 0) {
			counted = false
			run, err := s.Store.GetBackupRun(ctx, l[0].ID)
			if err != nil {
				return nil, false, err
			}
			snaps = []snapInfo{{ID: id, Created: run.EndedAt}}
		}
		vms, err := s.vmObjects(ctx, a.ID, snaps, l)
		if err != nil {
			return nil, false, err
		}
		for i := range vms {
			vms[i].Host = a.Hostname
		}
		out = append(out, vms...)
	}
	sortVMs(out)
	return out, counted, nil
}

// vmsOf liefert die VMs eines Stands aus dem Bericht seines Laufs, nach
// Name; leer, wenn es den Lauf nicht mehr gibt.
func (s *Server) vmsOf(ctx context.Context, t snapshotTarget) ([]vmPoint, error) {
	runs, err := s.Store.DoneBackupRuns(ctx, t.Owner.String())
	if err != nil {
		return nil, err
	}
	l, err := s.vmObjects(ctx, t.ID, []snapInfo{{ID: t.Snap}}, runs)
	var out []vmPoint
	for _, o := range l {
		out = append(out, o.Points[0])
	}
	return out, err
}

type vmFileRow struct {
	Name, Note string
	Dir        string // Ordner auf dem Host
	DirHref    string
	Path       string // Pfad im Stand für Herunterladen und Fassungen
	Versions   string
	Size       int64
	Modified   time.Time
	Missing    bool
}

type vmFileGroup struct {
	Title, Hint string
	Files       int // im Stand
	Size        int64
	Rows        []vmFileRow
}

type vmPage struct {
	PC       store.Agent
	Foreign  string
	Base     string // /pcs/<id>/stand/<stand>
	Self     string // Adresse dieser Seite
	Snapshot string
	At       time.Time
	*hyperv.Description
	Status   vmStatus
	Points   []vmPoint
	Groups   []vmFileGroup
	Files    int
	Size     int64
	Missing  int
	Guardian *hyperv.Guardian
	Indexed  bool // Fassungen lassen sich zeigen
	restoreRights
}

func (s *Server) vmError(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, backuprepo.ErrNoVM) {
		s.renderError(w, r, http.StatusNotFound, "Diese VM gibt es in diesem Stand nicht.")
		return true
	}
	return s.repoError(w, r, err)
}

// vmTarget liest Stand und VM aus der Adresse.
func (s *Server) vmTarget(w http.ResponseWriter, r *http.Request) (snapshotTarget, string, bool) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return t, "", false
	}
	id := r.PathValue("vm")
	if !hyperv.ValidID(id) {
		s.vmError(w, r, backuprepo.ErrNoVM)
		return t, "", false
	}
	return t, id, true
}

func (s *Server) getVM(w http.ResponseWriter, r *http.Request) {
	t, id, ok := s.vmTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var files backuprepo.VMFiles
	p := vmPage{PC: t.Agent, Snapshot: t.Snap.String(), Foreign: t.Foreign, Base: "/pcs/" + t.ID + "/stand/" + t.Snap.String(), Self: vmURL(t.ID, t.Snap.String(), id)}
	err := s.readRepo(ctx, func(rs *repo.Store) error {
		vms, d, f, err := backuprepo.ReadVM(ctx, rs, t.Owner, t.Snap, id)
		p.At, p.Description, files = vms.Snapshot.Created, d, f
		if err == nil && d.VM.TPM {
			p.Guardian = vms.Guardian
		}
		return err
	})
	if s.vmError(w, r, err) {
		return
	}
	if p.restoreRights, err = s.restoreRightsFor(ctx, t); err != nil {
		s.fail(w, r, err)
		return
	}
	x := s.files(ctx)
	if x != nil {
		defer x.Close()
		p.Indexed = true
	}
	snaps, err := s.snapsFrom(ctx, x, t.Owner, t.Snap)
	if s.repoError(w, r, err) {
		return
	}
	runs, err := s.Store.DoneBackupRuns(ctx, t.Owner.String())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	all, err := s.vmObjects(ctx, t.ID, snaps, runs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, o := range all {
		if o.ID == id {
			p.Points = o.Points
		}
	}
	for i := range p.Points {
		p.Points[i].Current = p.Points[i].Snapshot == t.Snap.String()
	}

	p.Groups = groupVMFiles(p.Description, files, p.Base)
	for _, g := range p.Groups {
		for _, f := range g.Rows {
			if f.Missing {
				p.Missing++
			}
		}
	}
	host := 0 // Dateien der VM selbst, ohne die von WinFleet
	for _, f := range files.Files {
		p.Files++
		p.Size += f.Item.Size
		if f.Volume != hyperv.VolumeGUID {
			host++
		}
	}
	p.Status = vmStatus{protocol.BackupVM{Consistency: p.Consistency, Reason: p.Reason, MissingTotal: p.Missing, BackupCount: protocol.BackupCount{Files: int64(host)}}}
	s.render(w, r, http.StatusOK, "pc_vm.html", page{Title: p.VM.Name + " auf " + t.From(), Nav: "pcs", Data: p})
}

func winSplit(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

// groupVMFiles bündelt die Dateien einer VM nach ihrer Aufgabe.
func groupVMFiles(d *hyperv.Description, files backuprepo.VMFiles, base string) []vmFileGroup {
	const (
		gDisks = iota
		gConfig
		gCheckpoints
		gRecovery
		gInfo
	)
	groups := []vmFileGroup{
		gDisks:       {Title: "Festplatten"},
		gConfig:      {Title: "Konfiguration und Zustand"},
		gCheckpoints: {Title: "Prüfpunkte"},
		gRecovery:    {Title: "Prüfpunkt der Sicherung", Hint: "Hat WinFleet für die Dauer der Sicherung angelegt. Der Restore wendet ihn an und löscht ihn."},
		gInfo:        {Title: "Von WinFleet dazugelegt", Hint: "Damit baut der Restore die VM auf einem anderen Host auf."},
	}

	disks := map[string]string{} // Pfad auf dem Host → Platz
	for _, x := range d.VM.Disks {
		if x.PassThrough {
			continue
		}
		slot := fmt.Sprintf("%s %d:%d", x.Controller, x.Number, x.Location)
		note := "Festplatte an " + slot
		if len(x.Chain) > 0 && x.Chain[0].Size > 0 {
			note += ", " + size(x.Chain[0].Size) + " virtuell"
		}
		disks[strings.ToLower(x.Path)] = note
		for i, c := range x.Chain {
			if i > 0 {
				disks[strings.ToLower(c.Path)] = "gehört zur Festplatte an " + slot
			}
		}
	}
	points := map[string]string{} // Platte oder ID → Name des Prüfpunkts
	for _, c := range d.VM.Checkpoints {
		points[c.ID] = c.Name
		for _, f := range c.Disks {
			if low := strings.ToLower(f); disks[low] == "" {
				disks[low] = "Prüfpunkt „" + c.Name + "“"
			}
		}
	}
	recovery := map[string]bool{}
	if d.Recovery != nil {
		for _, f := range d.Recovery.Files {
			recovery[strings.ToLower(f)] = true
		}
	}

	place := func(host, name string) (group int, note string) {
		low, file := strings.ToLower(host), strings.ToLower(name)
		id := file
		if len(id) > 36 {
			id = id[:36]
		}
		if recovery[low] || d.Recovery != nil && id == d.Recovery.ID {
			return gRecovery, ""
		}
		if backuprepo.IsVMDisk(file) {
			return gDisks, disks[low]
		}
		if n, ok := points[id]; ok {
			return gCheckpoints, "Prüfpunkt „" + n + "“"
		}
		return gConfig, vmFileNote(file)
	}
	for _, f := range files.Files {
		dir, name := winSplit(f.Item.Path)
		row := vmFileRow{Name: name, Dir: dir, Path: f.Item.Path, Size: f.Item.Size}
		if f.Item.ModTime != 0 {
			row.Modified = time.Unix(0, f.Item.ModTime)
		}
		if parts, err := backuprepo.PathParts(f.Item.Path); err == nil && len(parts) > 1 {
			row.DirHref = folderURL(base, parts[:len(parts)-1])
			row.Versions = folderURL(base+"/fassungen", parts)
		}
		g := gInfo
		switch {
		case f.Volume != hyperv.VolumeGUID:
			host := f.Old
			if host == "" {
				host = f.Item.Path
			}
			g, row.Note = place(host, name)
		case name == hyperv.GuardianName:
			row.Note = "Guardian-Zertifikate des Hosts für das vTPM, verschlüsselt"
		default:
			row.Note = "Beschreibung der VM"
		}
		groups[g].Rows = append(groups[g].Rows, row)
		groups[g].Files++
		groups[g].Size += row.Size
	}
	for _, f := range slices.Concat(files.Missing, files.MissingRecovery) {
		dir, name := winSplit(f)
		g, note := place(f, name)
		groups[g].Rows = append(groups[g].Rows, vmFileRow{Name: name, Dir: dir, Note: note, Missing: true})
	}
	return slices.DeleteFunc(groups, func(g vmFileGroup) bool { return len(g.Rows) == 0 })
}

// vmFileNote sagt, was in einer Datei der Konfiguration steht.
func vmFileNote(name string) string {
	switch name[strings.LastIndexByte(name, '.')+1:] {
	case "vmcx", "xml":
		return "Einstellungen der VM"
	case "vmgs":
		return "Firmware und vTPM"
	case "vmrs", "vsv":
		return "Laufzeitzustand"
	case "bin":
		return "Arbeitsspeicher"
	}
	return ""
}

// vmBundle liest für Herunterladen und Zurückschreiben die Dateien der VM.
func (s *Server) vmBundle(ctx context.Context, t snapshotTarget, id string) (name string, created time.Time, items []backuprepo.Item, err error) {
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		vms, d, f, err := backuprepo.ReadVM(ctx, rs, t.Owner, t.Snap, id)
		if err != nil {
			return err
		}
		name, created = d.VM.Name, vms.Snapshot.Created
		host := false
		for _, x := range f.Files {
			items = append(items, x.Item)
			host = host || x.Volume != hyperv.VolumeGUID
		}
		if !host {
			items = nil
		}
		return nil
	})
	return name, created, items, err
}

const textNoVMFiles = "Von dieser VM ist nur die Beschreibung im Stand. Meist nimmt ein Ausschluss ihren Ordner aus."

// postVMDownload liefert alle Dateien einer VM als ein ZIP, mit den Ordnern
// des Hosts, mit Passwort (I16) und Eintrag im Audit-Log.
func (s *Server) postVMDownload(w http.ResponseWriter, r *http.Request) {
	t, id, ok := s.vmTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	name, created, items, err := s.vmBundle(ctx, t, id)
	if s.vmError(w, r, err) {
		return
	}
	if len(items) == 0 {
		s.renderError(w, r, http.StatusConflict, textNoVMFiles)
		return
	}
	if !s.confirmPassword(w, r, fmt.Sprintf("alle %d Dateien der VM %s aus dem Stand vom %s von %s herunterladen", len(items), name, localTime(created), t.From()), vmURL(t.ID, t.Snap.String(), id)) {
		return
	}
	detail := fmt.Sprintf("VM %s (%s), %d Dateien als ZIP aus Stand %s vom %s", name, id, len(items), t.Snap, localTime(created))
	if t.Foreign != "" {
		detail += " von " + t.From()
	}
	started := false
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		if err := s.Store.Record(ctx, actor(r), "backup.download", t.ID, detail, s.Now()); err != nil {
			return err
		}
		started = true
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", attachment(t.Hostname+"-"+manifest.SafeName(name)+".zip"))
		return zipItems(ctx, w, rs, func(add func(backuprepo.Item) error) error {
			for _, it := range items {
				it.Rel = zipPath(it.Path)
				if err := add(it); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil && started {
		s.Log.Warn("Herunterladen abgebrochen", "pc", t.ID, "stand", t.Snap.String(), "vm", id, "err", err)
		return
	}
	s.repoError(w, r, err)
}

// zipPath macht aus C:\VMs\a.vhdx den Pfad C/VMs/a.vhdx im ZIP.
func zipPath(p string) string {
	parts := strings.Split(p, `\`)
	for i := range parts {
		parts[i] = manifest.SafeName(strings.TrimSuffix(parts[i], ":"))
	}
	return strings.Join(parts, "/")
}

// postVMRestore schreibt alle Dateien einer VM nach
// C:\WinFleet-Wiederherstellung auf den Host, je Datei ein Auftrag.
func (s *Server) postVMRestore(w http.ResponseWriter, r *http.Request) {
	t, id, ok := s.vmTarget(w, r)
	if !ok || !s.restoreAllowed(w, r, t, protocol.RestoreFolder) {
		return
	}
	ctx := r.Context()
	_, created, items, err := s.vmBundle(ctx, t, id)
	if s.vmError(w, r, err) {
		return
	}
	switch {
	case len(items) == 0:
		s.renderError(w, r, http.StatusConflict, textNoVMFiles)
		return
	case len(items) > maxPick:
		s.renderError(w, r, http.StatusUnprocessableEntity, fmt.Sprintf("Diese VM hat %d Dateien, zurückschreiben lassen sich hier höchstens %d auf einmal. Nehmen Sie winfleet-restore vm.", len(items), maxPick))
		return
	}
	s.enqueueRestore(w, r, t, created, items, protocol.RestoreFolder)
}
