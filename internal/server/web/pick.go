package web

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
)

// Herunterladen und Zurückschreiben aus einem Stand (B5, Datensicherung-Plan
// Abschnitt 9, Weg 1): eine Datei direkt, ein Ordner oder mehrere Einträge
// als ein ZIP, mit Passwort (I16) und Eintrag im Audit-Log vor dem ersten
// Byte. Zurückschreiben ist je Eintrag ein Auftrag.

// maxPick begrenzt die markierten Einträge (E42).
const maxPick = 50

// picked liest die Auswahl: nur ist der Knopf in einer Zeile, sonst zählen
// die Häkchen pfad. Alle liegen im selben Ordner.
func (s *Server) picked(w http.ResponseWriter, r *http.Request) ([][]string, bool) {
	r.PostFormValue("nur") // liest das Formular
	list := r.PostForm["nur"]
	if len(list) == 0 {
		list = r.PostForm["pfad"]
	}
	switch {
	case len(list) == 0:
		s.renderError(w, r, http.StatusBadRequest, "Nichts markiert. Markieren Sie Dateien oder Ordner in der Liste.")
		return nil, false
	case len(list) > maxPick:
		s.renderError(w, r, http.StatusUnprocessableEntity, fmt.Sprintf("%d Einträge markiert, höchstens %d auf einmal. Nehmen Sie den Ordner darüber.", len(list), maxPick))
		return nil, false
	}
	var out [][]string
	seen := map[string]bool{}
	for _, v := range list {
		p, err := backuprepo.PathParts(v)
		if err != nil || len(p) == 0 || len(out) > 0 && !slices.Equal(p[:len(p)-1], out[0][:len(out[0])-1]) {
			s.renderError(w, r, http.StatusNotFound, "Diesen Eintrag gibt es nicht.")
			return nil, false
		}
		if key := strings.Join(p, `\`); !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	return out, true
}

// known sagt, was die Einträge sind, aus dem Index, sonst aus dem Manifest.
func (s *Server) known(ctx context.Context, t snapshotTarget, paths [][]string) (created time.Time, out []fileindex.Entry, err error) {
	if x := s.files(ctx); x != nil {
		defer x.Close()
		snaps, err := x.Snaps(ctx, t.Owner)
		if i := slices.IndexFunc(snaps, func(p fileindex.Snap) bool { return p.ID == t.Snap && p.Ready }); err == nil && i >= 0 {
			for _, p := range paths {
				e, ok, err := x.Lookup(ctx, t.Owner, t.Snap, p)
				if err != nil {
					return created, nil, err
				}
				if !ok {
					return created, nil, backuprepo.ErrNoEntry
				}
				out = append(out, e)
			}
			return snaps[i].Created, out, nil
		}
	}
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		snap, items, err := backuprepo.Locate(ctx, rs, t.Owner, t.Snap, paths)
		created = snap.Created
		for _, it := range items {
			out = append(out, fileindex.Entry{Name: it.Name, Kind: it.Kind, Size: it.Size})
		}
		return err
	})
	return created, out, err
}

// pickText nennt die Auswahl für Rückfrage und Audit-Log.
func pickText(paths [][]string) string {
	if len(paths) == 1 {
		return strings.Join(paths[0], `\`)
	}
	var names []string
	for _, p := range paths {
		names = append(names, p[len(p)-1])
	}
	up := strings.Join(paths[0][:len(paths[0])-1], `\`)
	if up == "" {
		return fmt.Sprintf("%d Volumes (%s)", len(paths), strings.Join(names, ", "))
	}
	return fmt.Sprintf("%d Einträge aus %s (%s)", len(paths), up, strings.Join(names, ", "))
}

func pickBack(t snapshotTarget, paths [][]string) string {
	return folderURL("/pcs/"+t.ID+"/stand/"+t.Snap.String(), paths[0][:len(paths[0])-1])
}

// postSnapshotDownload liefert eine Datei oder ein ZIP.
func (s *Server) postSnapshotDownload(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	paths, ok := s.picked(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	// Erst nachsehen, was es ist, dann fragen.
	created, list, err := s.known(ctx, t, paths)
	if s.repoError(w, r, err) {
		return
	}
	if slices.ContainsFunc(list, func(e fileindex.Entry) bool { return !downloadable(e.Kind) }) {
		s.renderError(w, r, http.StatusUnprocessableEntity, "Verknüpfungen lassen sich nicht herunterladen, nur Dateien und Ordner.")
		return
	}
	single := len(list) == 1 && !list[0].IsContainer()
	text := pickText(paths)
	if !s.confirmPassword(w, r, fmt.Sprintf("%s aus dem Stand vom %s von %s herunterladen", text, localTime(created), t.From()), pickBack(t, paths)) {
		return
	}
	detail := fmt.Sprintf("%s als ZIP aus Stand %s vom %s", text, t.Snap, localTime(created))
	switch {
	case single:
		detail = fmt.Sprintf("Datei %s (%s) aus Stand %s vom %s", text, size(list[0].Size), t.Snap, localTime(created))
	case len(list) == 1:
		detail = "Ordner " + detail
	}
	if t.Foreign != "" {
		detail += " von " + t.From()
	}
	started := false
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		_, items, err := backuprepo.Locate(ctx, rs, t.Owner, t.Snap, paths)
		if err != nil {
			return err
		}
		if single && items[0].Missing {
			return fmt.Errorf("%w: Hardlink ohne Datei", backuprepo.ErrNoEntry)
		}
		if err := s.Store.Record(ctx, actor(r), "backup.download", t.ID, detail, s.Now()); err != nil {
			return err
		}
		started = true
		if single {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", attachment(list[0].Name))
			w.Header().Set("Content-Length", strconv.FormatInt(items[0].Size, 10))
			_, err := io.Copy(w, rs.Open(ctx, items[0].Chunks))
			return err
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", attachment(t.Hostname+"-"+zipName(paths)+".zip"))
		return writeZip(ctx, w, rs, t.Owner, t.Snap, items)
	})
	if err != nil && started {
		// Die Antwort hat schon begonnen; der Browser sieht einen Abbruch.
		s.Log.Warn("Herunterladen abgebrochen", "pc", t.ID, "stand", t.Snap.String(), "err", err)
		return
	}
	s.repoError(w, r, err)
}

// zipName ist der Ordner selbst, bei mehreren Einträgen der Ordner, in dem
// sie liegen.
func zipName(paths [][]string) string {
	p := paths[0]
	if len(paths) > 1 {
		p = p[:len(p)-1]
	}
	if len(p) == 0 {
		return "Volumes"
	}
	name := strings.TrimSuffix(p[len(p)-1], ":")
	if len(paths) > 1 {
		name += "-Auswahl"
	}
	return name
}

// restoreLifetime: So lange wartet das Zurückschreiben auf einen PC, der
// gerade aus ist.
const restoreLifetime = 24 * time.Hour

// postSnapshotRestore schreibt Einträge auf den PC zurück (S8), je Eintrag
// ein Auftrag: nach C:\WinFleet-Wiederherstellung\<Stand> ohne
// Passwortabfrage (entschieden 2026-12-23, dabei verlassen die Daten
// WinFleet nicht), mit ziel=original an den alten Ort, nur mit Passwort und
// Vermerk am PC. Überschrieben wird nie.
func (s *Server) postSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	paths, ok := s.picked(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	mode := protocol.RestoreFolder
	if r.PostFormValue("ziel") == string(protocol.RestoreOriginal) {
		mode = protocol.RestoreOriginal
	}
	if !s.restoreAllowed(w, r, t, mode) {
		return
	}
	created, list, err := s.known(ctx, t, paths)
	if s.repoError(w, r, err) {
		return
	}
	if slices.ContainsFunc(list, func(e fileindex.Entry) bool { return !downloadable(e.Kind) }) {
		s.renderError(w, r, http.StatusUnprocessableEntity, "Verknüpfungen lassen sich nicht zurückschreiben, nur Dateien und Ordner.")
		return
	}
	if mode == protocol.RestoreOriginal {
		what := fmt.Sprintf("%s aus dem Stand vom %s von %s auf %s an den alten Ort zurückschreiben", pickText(paths), localTime(created), t.From(), t.Hostname)
		if !s.confirmPassword(w, r, what, pickBack(t, paths)) {
			return
		}
	}
	var items []backuprepo.Item
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		var err error
		_, items, err = backuprepo.Locate(ctx, rs, t.Owner, t.Snap, paths)
		return err
	})
	if s.repoError(w, r, err) {
		return
	}
	s.enqueueRestore(w, r, t, created, items, mode)
}

// restoreAllowed prüft, ob Zurückschreiben in diesem Modus geht; sonst hat
// es die Fehlerseite schon geschrieben.
func (s *Server) restoreAllowed(w http.ResponseWriter, r *http.Request, t snapshotTarget, mode protocol.RestoreMode) bool {
	rights, err := s.restoreRightsFor(r.Context(), t)
	switch {
	case err != nil:
		s.fail(w, r, err)
	case !rights.Restore && !rights.NeedsNote:
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Zurückschreiben geht nur auf einen aktiven PC mit eingeschalteter Sicherung und einem Agent ab %s. Herunterladen geht trotzdem.", protocol.MinAgentBackup))
	case rights.NeedsNote || mode == protocol.RestoreOriginal && !rights.Allowed:
		s.renderError(w, r, http.StatusConflict, fmt.Sprintf("Dafür fehlt der Vermerk am PC: Führen Sie auf %s als Administrator „winfleet-agent restore-allow“ aus. Er gilt 24 Stunden und ist hier nach dem nächsten Kontakt des PCs bekannt.", t.Hostname))
	case s.Agents == nil:
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
	default:
		return true
	}
	return false
}

// enqueueRestore legt je Eintrag einen Auftrag an, jeden mit Eintrag im
// Audit-Log, und führt zur PC-Seite.
func (s *Server) enqueueRestore(w http.ResponseWriter, r *http.Request, t snapshotTarget, created time.Time, items []backuprepo.Item, mode protocol.RestoreMode) {
	ctx := r.Context()
	where := "nach WinFleet-Wiederherstellung"
	if mode == protocol.RestoreOriginal {
		where = "an den alten Ort"
	}
	for _, it := range items {
		detail := fmt.Sprintf("%s aus Stand %s vom %s %s", it.Path, t.Snap, localTime(created), where)
		if t.Foreign != "" {
			detail += ", Stand von " + t.From()
		}
		if err := s.Store.Record(ctx, actor(r), "backup.restore", t.ID, detail, s.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
		if _, err := s.Agents.Enqueue(ctx, actor(r), t.ID, protocol.CmdBackupRestore,
			protocol.BackupRestoreParams{Snapshot: t.Snap.String(), Entry: it.ID, Mode: mode}, restoreLifetime); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/pcs/"+t.ID+"?ok=zurueckschreiben", http.StatusSeeOther)
}

// writeZip schreibt die Einträge als ZIP: ein einzelner Ordner ohne sich
// selbst, mehrere unter ihrem Namen.
func writeZip(ctx context.Context, w io.Writer, rs *repo.Store, pc, id backup.ID, items []backuprepo.Item) error {
	return zipItems(ctx, w, rs, func(add func(backuprepo.Item) error) error {
		return backuprepo.WalkItems(ctx, rs, pc, id, items, add)
	})
}

// zipItems schreibt, was each liefert, unter Item.Rel ins ZIP. Was sich nicht
// als Datei mitgeben lässt (Verknüpfungen, Hardlinks auf Dateien außerhalb),
// nennt WinFleet-Hinweise.txt.
func zipItems(ctx context.Context, w io.Writer, rs *repo.Store, each func(add func(backuprepo.Item) error) error) error {
	zw := zip.NewWriter(w)
	var notes []string
	add := func(it backuprepo.Item) error {
		h := &zip.FileHeader{Name: it.Rel, Method: zip.Deflate}
		if it.ModTime != 0 {
			h.Modified = time.Unix(0, it.ModTime)
		}
		switch {
		case it.IsContainer():
			h.Name += "/"
			h.Method = zip.Store
			_, err := zw.CreateHeader(h)
			return err
		case it.Kind == manifest.File, it.Kind == manifest.Hardlink && !it.Missing:
			f, err := zw.CreateHeader(h)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, rs.Open(ctx, it.Chunks))
			return err
		case it.Kind == manifest.Hardlink:
			notes = append(notes, it.Rel+": Hardlink auf eine Datei außerhalb dieses Ordners, nicht enthalten")
		default:
			notes = append(notes, fmt.Sprintf("%s: %s auf %s, nicht verfolgt", it.Rel, kindText(it.Kind), it.Target))
		}
		return nil
	}
	if err := each(add); err != nil {
		return err
	}
	if len(notes) > 0 {
		f, err := zw.Create("WinFleet-Hinweise.txt")
		if err != nil {
			return err
		}
		if _, err := io.WriteString(f, strings.Join(notes, "\r\n")+"\r\n"); err != nil {
			return err
		}
	}
	return zw.Close()
}
