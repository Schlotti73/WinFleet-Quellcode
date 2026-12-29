package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Suche über alle Stände eines PCs (E42), nur über den Index der
// Dateinamen. Eine Suche über alle PCs gibt es bewusst nicht.

const (
	maxHits      = 500
	maxQuery     = 200 // Zeichen
	searchBudget = 30 * time.Second
)

type searchHit struct {
	fileindex.Hit
	Folder   string // Adresse des Ordners, in dem der Treffer liegt
	Dir      string // sein Pfad
	Open     string // bei Ordnern: Adresse des Treffers selbst
	Versions string
	Post     string
	Full     string
	Download bool
}

type searchPage struct {
	PC      store.Agent
	Foreign string
	Base    string
	Back    string
	Text    string
	Path    string // Ordner, aus dem die Suche kommt
	Here    bool   // nur darin und darunter
	From    string
	To      string
	Changed bool
	Deleted bool
	Done    bool // es wurde gesucht
	Hits    []searchHit
	More    bool
	Limit   int
	Waiting int // Stände, die noch nicht im Index sind
	restoreRights
}

func (s *Server) getFileSearch(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	base := "/pcs/" + t.ID + "/stand/" + t.Snap.String()
	p := searchPage{PC: t.Agent, Foreign: t.Foreign, Base: base, Back: folderURL(base, path), Path: strings.Join(path, `\`),
		Text: strings.TrimSpace(q.Get("q")), Here: q.Get("hier") != "" && len(path) > 0, From: q.Get("von"), To: q.Get("bis"),
		Changed: q.Get("zeit") == "geaendert", Deleted: q.Get("weg") != "", Limit: maxHits}
	pg := page{Title: "Suche in den Ständen von " + t.Hostname, Nav: "pcs"}
	render := func(code int) {
		pg.Data = p
		s.render(w, r, code, "pc_search.html", pg)
	}
	x := s.files(ctx)
	if x == nil {
		pg.Error = "Die Suche geht erst, wenn der Index der Dateinamen da ist. Der Server legt ihn etwa eine Minute nach dem Start im Hintergrund an."
		render(http.StatusServiceUnavailable)
		return
	}
	defer x.Close()
	snaps, err := x.Snaps(ctx, t.Owner)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, v := range snaps {
		if !v.Ready {
			p.Waiting++
		}
	}
	query := fileindex.Query{Text: p.Text, Changed: p.Changed, Deleted: p.Deleted, Limit: maxHits}
	if p.Here {
		query.Folder = path
	}
	bad := ""
	day := func(v string) time.Time {
		if v == "" {
			return time.Time{}
		}
		d, err := time.ParseInLocation(time.DateOnly, v, time.Local)
		if err != nil || d.Year() < 1980 || d.Year() > 2200 {
			bad = "Bitte ein gültiges Datum wählen."
		}
		return d
	}
	query.From, query.To = day(p.From), day(p.To)
	if !query.To.IsZero() {
		query.To = query.To.AddDate(0, 0, 1) // einschließlich
	}
	switch {
	case bad != "":
	case !query.From.IsZero() && !query.To.IsZero() && !query.From.Before(query.To):
		bad = "„von“ liegt nach „bis“."
	case len([]rune(p.Text)) > maxQuery:
		bad = "Der Suchtext ist zu lang."
	case p.Text == "" && q.Has("q"):
		bad = "Bitte einen Namen oder einen Teil davon eingeben, * steht für alles."
	}
	if bad != "" {
		pg.Error = bad
		render(http.StatusUnprocessableEntity)
		return
	}
	if p.Text == "" {
		render(http.StatusOK)
		return
	}
	if p.restoreRights, err = s.restoreRightsFor(ctx, t); err != nil {
		s.fail(w, r, err)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, searchBudget)
	defer cancel()
	hits, more, err := x.Search(sctx, t.Owner, query)
	if err != nil && sctx.Err() != nil && ctx.Err() == nil {
		pg.Error = "Die Suche hat zu lange gedauert. Bitte enger fassen, etwa mit einem Ordner oder einem längeren Namen."
		render(http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p.Done, p.More = true, more
	for _, h := range hits {
		post := "/pcs/" + t.ID + "/stand/" + h.Snapshot.String()
		up := h.Path[:len(h.Path)-1]
		x := searchHit{Hit: h, Folder: folderURL(post, up), Dir: strings.Join(up, `\`), Post: post, Full: strings.Join(h.Path, `\`), Download: downloadable(h.Kind)}
		if h.IsContainer() {
			x.Open = folderURL(post, h.Path)
		}
		if h.Entry.Versions > 1 {
			x.Versions = folderURL(post+"/fassungen", h.Path)
		}
		p.Hits = append(p.Hits, x)
	}
	render(http.StatusOK)
}
