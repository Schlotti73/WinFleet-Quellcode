package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Stände durchsuchen wie im Explorer (E42): links der Baum, rechts die
// Liste, oben Datum und Blättern im selben Ordner, dazu die Fassungen einer
// Datei. Grundlage ist der Index der Dateinamen (I25); steht ein Stand noch
// nicht darin, liest die Seite sein Manifest. Adressen nennen Pfade, denn
// die Nummern der Einträge gelten nur in einem Stand.

// maxListing begrenzt die Einträge eines Ordners auf der Seite.
const maxListing = 2000

// files öffnet den Index der Dateinamen; nil, wenn es keinen gibt.
func (s *Server) files(ctx context.Context) *fileindex.Index {
	if s.Files == nil {
		return nil
	}
	x, err := s.Files(ctx)
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, backuprepo.ErrNotConfigured) && !errors.Is(err, backuprepo.ErrUnconfirmed) {
			s.Log.Warn("Index der Dateinamen", "err", err)
		}
		return nil
	}
	return x
}

// snapInfo ist ein Stand in der Auswahl.
type snapInfo struct {
	ID      backup.ID
	Created time.Time
	Files   int64
	Size    int64
}

type crumb struct {
	Name, Href string
}

// treeNode ist ein Ordner im Baum. Open: Kids stehen da.
type treeNode struct {
	Name, Path, Href, More string // More: Adresse zum Nachladen der Unterordner
	HasKids, Open, Current bool
	Page                   bool // Href ist eine eigene Seite, kein Ordner
	Kids                   []treeNode
}

type browseEntry struct {
	fileindex.Entry
	Path, Href string // Href nur bei Ordnern
	Versions   string // Adresse der Fassungen
	Download   bool
	Page       bool // wie bei treeNode
}

// restoreRights sagt, was von einem Stand auf den PC zurückgeht.
type restoreRights struct {
	Restore bool // PC aktiv, Sicherung an, bei Ständen eines alten PCs mit Vermerk
	// Allowed: Der Vermerk am PC gilt (restore-allow), also auch der Modus
	// original.
	Allowed bool
	// NeedsNote: Nur der Vermerk fehlt.
	NeedsNote bool
}

type browsePage struct {
	PC      store.Agent
	Foreign string // Name des alten PCs bei dessen Ständen
	Snap    snapInfo
	Base    string // /pcs/<id>/stand/<stand>
	Path    string
	Up      string // Adresse des Ordners darüber
	Wanted  string // verlangter Pfad, wenn es ihn nicht gibt
	Asked   string // verlangtes Datum, wenn es an dem Tag keinen Stand gab
	Crumbs  []crumb
	Entries []browseEntry
	More    int
	Tree    []treeNode
	Older   string // Adresse des Stands davor, selber Ordner
	Newer   string
	Day     string // Tag des Stands für das Datumsfeld
	Min     string
	Max     string
	Slow    bool // aus dem Manifest gelesen
	Waiting int  // Stände, die auf das Einlesen warten
	HasVMs  bool
	restoreRights
}

func folderURL(base string, path []string) string {
	if len(path) == 0 {
		return base
	}
	return base + "?pfad=" + url.QueryEscape(strings.Join(path, `\`))
}

// pathFrom liest den Pfad aus der Adresse.
func pathFrom(r *http.Request, name string) ([]string, error) {
	return backuprepo.PathParts(r.URL.Query().Get(name))
}

const textBadPath = "Diesen Pfad gibt es nicht."

// restoreRightsFor prüft, ob Zurückschreiben auf den PC geht.
func (s *Server) restoreRightsFor(ctx context.Context, t snapshotTarget) (restoreRights, error) {
	var x restoreRights
	be, err := policy.BackupForAgent(ctx, s.Store, t.ID)
	if errors.Is(err, store.ErrNotFound) {
		return x, nil
	}
	if err != nil {
		return x, err
	}
	on := t.Status == store.StatusActive && be.Active()
	x.Allowed = on && t.RestoreUntil.After(s.Now())
	x.Restore = on && (t.Foreign == "" || x.Allowed)
	x.NeedsNote = on && !x.Restore
	return x, nil
}

// snapsFrom liefert die Stände des PCs aus dem Index der Dateinamen, sonst
// aus dem Repository, älteste zuerst.
func (s *Server) snapsFrom(ctx context.Context, x *fileindex.Index, owner, need backup.ID) ([]snapInfo, error) {
	var out []snapInfo
	if x != nil {
		list, err := x.Snaps(ctx, owner)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			out = append(out, snapInfo{p.ID, p.Created, p.Files, p.Size})
		}
		if slices.ContainsFunc(out, func(p snapInfo) bool { return p.ID == need }) || need.IsZero() && len(out) > 0 {
			return out, nil
		}
		out = nil
	}
	err := s.readRepo(ctx, func(rs *repo.Store) error {
		list, err := rs.Index.Snapshots(ctx, owner)
		for _, p := range list {
			out = append(out, snapInfo{p.ID, p.Created, p.Files, p.Size})
		}
		return err
	})
	return out, err
}

// folder liest einen Ordner aus dem Index, sonst aus dem Manifest.
func (s *Server) folder(ctx context.Context, x *fileindex.Index, owner, snap backup.ID, path []string) (f fileindex.Folder, slow bool, err error) {
	if x != nil {
		f, err = x.Folder(ctx, owner, snap, path, maxListing)
		if err == nil || ctx.Err() != nil {
			return f, false, err
		}
		if !errors.Is(err, fileindex.ErrNotIndexed) {
			s.Log.Warn("Index der Dateinamen", "err", err)
		}
	}
	if s.FilesMissing != nil {
		s.FilesMissing()
	}
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		var err error
		f, err = backuprepo.ReadFolder(ctx, rs, owner, snap, path, maxListing)
		return err
	})
	return f, true, err
}

func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	path, err := pathFrom(r, "pfad")
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, textBadPath)
		return
	}
	x := s.files(ctx)
	if x != nil {
		defer x.Close()
	}
	snaps, err := s.snapsFrom(ctx, x, t.Owner, t.Snap)
	if s.repoError(w, r, err) {
		return
	}
	at := slices.IndexFunc(snaps, func(p snapInfo) bool { return p.ID == t.Snap })
	if at < 0 {
		s.repoError(w, r, repo.ErrNotFound)
		return
	}
	f, slow, err := s.folder(ctx, x, t.Owner, t.Snap, path)
	if s.repoError(w, r, err) {
		return
	}
	p := browsePage{PC: t.Agent, Foreign: t.Foreign, Snap: snaps[at], Base: "/pcs/" + t.ID + "/stand/" + t.Snap.String(), Path: strings.Join(f.Path, `\`), More: f.More, Slow: slow}
	if p.restoreRights, err = s.restoreRightsFor(ctx, t); err != nil {
		s.fail(w, r, err)
		return
	}
	if slow && x != nil {
		if _, p.Waiting, err = x.Next(ctx); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if f.Missing {
		p.Wanted = strings.Join(path, `\`)
	}
	// Blättern behält den verlangten Ordner, auch wenn er hier fehlt.
	other := func(i int) string { return folderURL("/pcs/"+t.ID+"/stand/"+snaps[i].ID.String(), path) }
	if at > 0 {
		p.Older = other(at - 1)
	}
	if at < len(snaps)-1 {
		p.Newer = other(at + 1)
	}
	day := func(i int) string { return snaps[i].Created.Local().Format(time.DateOnly) }
	p.Day, p.Min, p.Max = day(at), day(0), day(len(snaps)-1)
	if asked, err := time.Parse(time.DateOnly, r.URL.Query().Get("datum")); err == nil && asked.Format(time.DateOnly) != p.Day {
		p.Asked = asked.Format("02.01.2006")
	}
	for i, name := range f.Path {
		p.Crumbs = append(p.Crumbs, crumb{name, folderURL(p.Base, f.Path[:i+1])})
	}
	if n := len(f.Path); n > 0 {
		p.Up = folderURL(p.Base, f.Path[:n-1])
	}
	p.Tree = s.tree(p.Base, f, 0, x != nil && !slow)
	if err := s.vmTree(ctx, t, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, e := range f.Entries {
		full := append(slices.Clip(f.Path), e.Name)
		b := browseEntry{Entry: e, Path: strings.Join(full, `\`), Download: downloadable(e.Kind)}
		if e.IsContainer() {
			b.Href = folderURL(p.Base, full)
		}
		if e.Versions > 1 {
			b.Versions = folderURL(p.Base+"/fassungen", full)
		}
		if e.Kind == manifest.Volume && e.Target == hyperv.VolumeGUID {
			// Ohne Herunterladen: Das Volume hält nur die Beschreibungen, die
			// Dateien einer VM bündelt ihre eigene Seite.
			b.Name, b.Href, b.Page, b.Download = textVMs, p.Base+"/vms", true, false
		}
		p.Entries = append(p.Entries, b)
	}
	s.render(w, r, http.StatusOK, "pc_snapshot.html", page{Title: "Stand von " + t.Hostname, Nav: "pcs", Data: p})
}

const textVMs = "Virtuelle Maschinen"

// vmTree zeigt das Volume Hyper-V im Baum mit den Namen der VMs statt mit
// <ID>.json (E47).
func (s *Server) vmTree(ctx context.Context, t snapshotTarget, p *browsePage) error {
	i := slices.IndexFunc(p.Tree, func(n treeNode) bool { return n.Path == hyperv.VolumeLabel })
	if i < 0 {
		return nil
	}
	p.HasVMs = true
	vms, err := s.vmsOf(ctx, t)
	if err != nil {
		return err
	}
	n := treeNode{Name: textVMs, Path: hyperv.VolumeLabel, Href: p.Base + "/vms", Page: true, Current: p.Tree[i].Current, HasKids: len(vms) > 0, Open: len(vms) > 0}
	for _, v := range vms {
		n.Kids = append(n.Kids, treeNode{Name: v.Name, Path: hyperv.VolumeLabel + `\` + v.ID, Href: v.Href, Page: true})
	}
	p.Tree[i] = n
	return nil
}

func downloadable(k manifest.Kind) bool {
	return k == manifest.File || k == manifest.Hardlink || k == manifest.Dir || k == manifest.Volume
}

// tree baut den Baum: offen sind die Ordner auf dem Weg. Mit more laden die
// übrigen ihre Unterordner beim Aufklappen nach.
func (s *Server) tree(base string, f fileindex.Folder, depth int, more bool) []treeNode {
	if depth >= len(f.Tree) {
		return nil
	}
	var out []treeNode
	for _, b := range f.Tree[depth] {
		full := append(slices.Clip(f.Path[:depth]), b.Name)
		n := branchNode(base, full, b, more)
		if depth < len(f.Path) && f.Path[depth] == b.Name {
			n.Kids = s.tree(base, f, depth+1, more)
			n.Open, n.Current = len(n.Kids) > 0, depth == len(f.Path)-1
		}
		out = append(out, n)
	}
	return out
}

func branchNode(base string, full []string, b fileindex.Branch, more bool) treeNode {
	n := treeNode{Name: b.Name, Path: strings.Join(full, `\`), Href: folderURL(base, full), HasKids: b.Kids}
	if more && b.Kids {
		n.More = folderURL(base+"/baum", full)
	}
	return n
}

// getSnapshotTree liefert die Unterordner eines Ordners als Stück HTML für
// das Aufklappen im Baum (explorer.js).
func (s *Server) getSnapshotTree(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	path, err := pathFrom(r, "pfad")
	x := s.files(r.Context())
	if err != nil || x == nil {
		http.Error(w, "nicht verfügbar", http.StatusNotFound)
		return
	}
	defer x.Close()
	list, err := x.Branches(r.Context(), t.Owner, t.Snap, path)
	if err != nil {
		http.Error(w, "nicht verfügbar", http.StatusNotFound)
		return
	}
	var nodes []treeNode
	for _, b := range list {
		nodes = append(nodes, branchNode("/pcs/"+t.ID+"/stand/"+t.Snap.String(), append(slices.Clip(path), b.Name), b, true))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages["pc_snapshot.html"].ExecuteTemplate(w, "tree", nodes); err != nil {
		s.Log.Warn("Baum", "err", err)
	}
}

// getSnapshotByDate öffnet den letzten Stand bis zum Ende des Tages im
// selben Ordner, vor dem ersten Stand diesen. von ist der gezeigte Stand; er
// sagt, ob es um den alten PC geht.
func (s *Server) getSnapshotByDate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	r.SetPathValue("snap", q.Get("von"))
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	day, err := time.ParseInLocation(time.DateOnly, q.Get("datum"), time.Local)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Bitte ein Datum wählen.")
		return
	}
	path, err := pathFrom(r, "pfad")
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, textBadPath)
		return
	}
	x := s.files(r.Context())
	if x != nil {
		defer x.Close()
	}
	snaps, err := s.snapsFrom(r.Context(), x, t.Owner, t.Snap)
	if s.repoError(w, r, err) {
		return
	}
	if len(snaps) == 0 {
		s.repoError(w, r, repo.ErrNotFound)
		return
	}
	pick := snaps[0]
	for _, p := range snaps {
		if p.Created.Before(day.AddDate(0, 0, 1)) {
			pick = p
		}
	}
	v := url.Values{"datum": {day.Format(time.DateOnly)}}
	if len(path) > 0 {
		v.Set("pfad", strings.Join(path, `\`))
	}
	http.Redirect(w, r, "/pcs/"+t.ID+"/stand/"+pick.ID.String()+"?"+v.Encode(), http.StatusSeeOther)
}

type versionRow struct {
	fileindex.Version
	Folder string // Adresse des Ordners in diesem Stand
	Post   string // /pcs/<id>/stand/<stand der Fassung>
}

type versionsPage struct {
	PC      store.Agent
	Foreign string
	Name    string
	Path    string
	Back    string
	Rows    []versionRow
	restoreRights
}

// getVersions zeigt die Fassungen einer Datei über alle Stände, ähnlich den
// Vorgängerversionen von Windows.
func (s *Server) getVersions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	path, err := pathFrom(r, "pfad")
	if err != nil || len(path) == 0 {
		s.renderError(w, r, http.StatusNotFound, textBadPath)
		return
	}
	x := s.files(ctx)
	if x == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Die Fassungen zeigt der Server erst, wenn der Index der Dateinamen fertig ist.")
		return
	}
	defer x.Close()
	list, err := x.Versions(ctx, t.Owner, path)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(list) == 0 {
		s.renderError(w, r, http.StatusNotFound, "Von dieser Datei gibt es keine Fassung mehr, etwa nach dem Aufräumen.")
		return
	}
	up := path[:len(path)-1]
	p := versionsPage{PC: t.Agent, Foreign: t.Foreign, Name: path[len(path)-1], Path: strings.Join(path, `\`),
		Back: folderURL("/pcs/"+t.ID+"/stand/"+t.Snap.String(), up)}
	if p.restoreRights, err = s.restoreRightsFor(ctx, t); err != nil {
		s.fail(w, r, err)
		return
	}
	for _, v := range list {
		post := "/pcs/" + t.ID + "/stand/" + v.Snapshot.String()
		p.Rows = append(p.Rows, versionRow{v, folderURL(post, up), post})
	}
	s.render(w, r, http.StatusOK, "pc_versions.html", page{Title: "Fassungen von " + p.Name, Nav: "pcs", Data: p})
}
