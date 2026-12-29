package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Zugriff auf Stände: Repository, Ziel aus der Adresse, Liste der Stände.
// Das Durchsuchen steht in browse.go, Herunterladen und Zurückschreiben in
// pick.go.

// readRepo gibt fn das Repository zum Lesen: über den Sicherungsdienst,
// der es mit laufenden Sicherungen teilt, sonst (Tests) unter der Sperre.
func (s *Server) readRepo(ctx context.Context, fn func(*repo.Store) error) error {
	if s.BackupRead != nil {
		return s.BackupRead(ctx, fn)
	}
	return s.lockedRepo(ctx, fn)
}

// writeRepo gibt fn das Repository für eine Änderung an Ständen: über den
// Sicherungsdienst, sonst (Tests, Kommandozeile) unter der Sperre.
func (s *Server) writeRepo(ctx context.Context, fn func(*repo.Store) error) error {
	if s.BackupWrite != nil {
		return s.BackupWrite(ctx, fn)
	}
	return s.lockedRepo(ctx, fn)
}

func (s *Server) lockedRepo(ctx context.Context, fn func(*repo.Store) error) error {
	unlock, err := backuprepo.Lock(s.Data)
	if err != nil {
		return err
	}
	defer unlock()
	rs, _, _, err := backuprepo.Open(ctx, s.Data)
	if err != nil {
		return fmt.Errorf("%w: %v", errRepoOpen, err)
	}
	defer rs.Index.Close()
	return fn(rs)
}

var errRepoOpen = errors.New("Repository nicht verfügbar")

// repoError zeigt einen Fehler beim Lesen; false, wenn es keiner war.
func (s *Server) repoError(w http.ResponseWriter, r *http.Request, err error) bool {
	var be *backuprun.Error
	switch {
	case err == nil:
		return false
	case errors.Is(err, backuprepo.ErrBusy), errors.As(err, &be) && be.Status == http.StatusConflict:
		s.renderError(w, r, http.StatusConflict, textStorageBusy)
	case errors.Is(err, repo.ErrNotFound), errors.Is(err, backuprepo.ErrNoEntry):
		s.renderError(w, r, http.StatusNotFound, "Diesen Stand oder Eintrag gibt es nicht mehr, etwa nach dem Aufräumen.")
	case errors.Is(err, errRepoOpen), errors.As(err, &be):
		s.renderError(w, r, http.StatusServiceUnavailable, textStorageOpen+" "+err.Error())
	default:
		s.fail(w, r, err)
	}
	return true
}

// snapshotTarget ist der Stand aus der Adresse: PC der Seite, PC des Stands
// (derselbe oder der zugeordnete alte) und Stand.
type snapshotTarget struct {
	store.Agent
	Owner   backup.ID
	Foreign string // Name des alten PCs, leer bei eigenen Ständen
	Snap    backup.ID
}

// From nennt die Herkunft für Rückfrage und Audit-Log.
func (t snapshotTarget) From() string {
	if t.Foreign == "" {
		return t.Hostname
	}
	return fmt.Sprintf("%s (alter PC von %s)", t.Foreign, t.Hostname)
}

func (s *Server) snapshotTarget(w http.ResponseWriter, r *http.Request) (snapshotTarget, bool) {
	var t snapshotTarget
	if s.Data == "" {
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
		return t, false
	}
	var err error
	t.Agent, err = s.Store.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return t, false
	} else if err != nil {
		s.fail(w, r, err)
		return t, false
	}
	pc, err1 := backup.ParseID(t.ID)
	var err2 error
	t.Snap, err2 = backup.ParseID(r.PathValue("snap"))
	if err1 != nil || err2 != nil {
		s.renderError(w, r, http.StatusNotFound, "Diesen Stand gibt es nicht.")
		return t, false
	}
	t.Owner, t.Foreign, err = s.snapshotOwner(r, t.Agent, pc, t.Snap)
	return t, !s.repoError(w, r, err)
}

func kindText(k manifest.Kind) string {
	switch k {
	case manifest.Symlink:
		return "symbolische Verknüpfung"
	case manifest.Junction:
		return "Junction"
	}
	return string(k)
}

// attachment setzt den Dateinamen für den Download, auch mit Umlauten.
func attachment(name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, ascii, rfc5987(name))
}

// rfc5987 kodiert einen Wert für filename* (RFC 5987, attr-char).
func rfc5987(v string) string {
	var b strings.Builder
	for _, c := range []byte(v) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("!#$&+-.^_`|~", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type snapshotsPage struct {
	PC      store.Agent
	Snaps   []snapshotRow
	Deleted []repo.Deleted // in der Karenz
	Kept    map[string]bool
}

type snapshotRow struct {
	repo.Snapshot
	CanKeep bool // es gibt einen abgeschlossenen Lauf dazu
}

// getSnapshots zeigt alle Stände eines PCs aus dem Index, neueste zuerst,
// dazu die in der Karenz.
func (s *Server) getSnapshots(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.Data == "" {
		s.renderError(w, r, http.StatusNotFound, textStorageNone)
		return
	}
	a, err := s.Store.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diesen PC gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	pc, err := backup.ParseID(a.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := snapshotsPage{PC: a, Kept: map[string]bool{}}
	var snaps []repo.Snapshot
	err = s.readRepo(ctx, func(rs *repo.Store) error {
		var err error
		if snaps, err = rs.Index.Snapshots(ctx, pc); err != nil {
			return err
		}
		dels, err := rs.DeletedSnapshots(ctx)
		for _, d := range dels {
			if d.PC == pc {
				p.Deleted = append(p.Deleted, d)
			}
		}
		return err
	})
	if s.repoError(w, r, err) {
		return
	}
	kept, err := s.Store.KeptSnapshots(ctx, a.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, k := range kept {
		p.Kept[k.Snapshot] = true
	}
	runs, err := s.Store.BackupRuns(ctx, a.ID, -1) // -1: alle (SQLite)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	done := map[string]bool{}
	for _, run := range runs {
		if run.Status == store.BackupDone && run.Snapshot != "" {
			done[run.Snapshot] = true
		}
	}
	for i := len(snaps) - 1; i >= 0; i-- {
		p.Snaps = append(p.Snaps, snapshotRow{Snapshot: snaps[i], CanKeep: done[snaps[i].ID.String()]})
	}
	s.render(w, r, http.StatusOK, "pc_snapshots.html", page{Title: "Stände von " + a.Hostname, Nav: "pcs", Data: p})
}
