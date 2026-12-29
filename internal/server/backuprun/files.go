package backuprun

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
)

// Der Index der Dateinamen (I25) entsteht im Hintergrund: beim Start alle
// fehlenden Stände, danach jeder neue. Sicherungen und Wartung gehen vor;
// deshalb liest IndexFiles je Zugriff nur einen Stand und gibt das
// Repository dazwischen frei.

const (
	filesFirst = time.Minute      // nach dem Start: erst die Ports
	filesIdle  = 5 * time.Minute  // nichts zu tun: nächster Blick, ohne Repository
	filesPause = time.Minute      // Sicherung läuft oder Repository belegt
	filesRetry = 30 * time.Minute // nach einem Fehler
	// filesPatience: So lange warten neue Stände auf eine laufende
	// Sicherung; danach geht es daneben weiter, denn eine erste Sicherung
	// kann Tage dauern.
	filesPatience = 30 * time.Minute
)

// filesState gehört der Goroutine von IndexFiles.
type filesState struct {
	synced  bool      // Stände seit dem letzten Wecken abgeglichen
	retried bool      // unlesbare Stände seit dem Start erneut versucht
	waiting time.Time // seit wann eine laufende Sicherung aufhält
}

// IndexFiles hält den Index aktuell, bis ctx endet.
func (s *Service) IndexFiles(ctx context.Context) {
	t := time.NewTimer(filesFirst)
	defer t.Stop()
	var st filesState
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.filesWake:
			st.synced = false
		case <-t.C:
		}
		wait, err := s.filesStep(ctx, &st)
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("Index der Dateinamen", "err", err)
		}
		t.Reset(wait)
	}
}

// wakeFiles meldet geänderte Stände.
func (s *Service) wakeFiles() {
	select {
	case s.filesWake <- struct{}{}:
	default:
	}
}

// filesStep macht den nächsten Schritt und nennt die Pause danach.
func (s *Service) filesStep(ctx context.Context, st *filesState) (time.Duration, error) {
	x, err := backuprepo.OpenFiles(ctx, s.Data)
	if errors.Is(err, backuprepo.ErrNotConfigured) || errors.Is(err, backuprepo.ErrUnconfirmed) {
		return filesIdle, nil
	}
	if err != nil {
		return filesRetry, err
	}
	defer x.Close()
	if !st.retried {
		if err := x.RetryBroken(ctx); err != nil {
			return filesRetry, err
		}
		st.retried = true
	}
	id, left, err := x.Next(ctx)
	if err != nil {
		return filesRetry, err
	}
	if st.synced && left == 0 {
		return filesIdle, nil
	}
	if backuprepo.MaintenanceDue(s.Data, s.Now(), time.Local) {
		return filesPause, nil
	}
	if s.Running() > 0 {
		if st.waiting.IsZero() {
			st.waiting = s.Now()
		}
		if s.Now().Sub(st.waiting) < filesPatience {
			return filesPause, nil
		}
	} else {
		st.waiting = time.Time{}
	}
	err = s.Read(ctx, func(rs *repo.Store) error {
		if !st.synced {
			if err := x.Sync(ctx, rs); err != nil {
				return err
			}
			st.synced = true
			var err error
			if id, left, err = x.Next(ctx); err != nil {
				return err
			}
		}
		if left == 0 {
			return nil
		}
		start := time.Now()
		err := x.Add(ctx, rs, id)
		if err == nil {
			s.Log.Info("Index der Dateinamen: Stand eingelesen", "stand", id, "dauer", time.Since(start).Round(time.Millisecond), "offen", left-1)
		}
		return err
	})
	var be *Error
	switch {
	case errors.Is(err, fileindex.ErrInterrupted):
		st.synced = false
		return time.Second, nil
	case errors.As(err, &be) && be.Status == http.StatusConflict:
		return filesPause, nil
	case errors.Is(err, fileindex.ErrManifest):
		return time.Second, err // vermerkt; weiter mit dem nächsten
	case err != nil:
		return filesRetry, err
	case left > 1:
		return 100 * time.Millisecond, nil
	}
	return filesIdle, nil
}

// Files öffnet den Index der Dateinamen für das Webinterface; der Aufrufer
// schließt ihn.
func (s *Service) Files(ctx context.Context) (*fileindex.Index, error) {
	return backuprepo.OpenFiles(ctx, s.Data)
}

// FilesMissing weckt das Einlesen: Eine Seite fand einen Stand nicht im
// Index.
func (s *Service) FilesMissing() { s.wakeFiles() }
