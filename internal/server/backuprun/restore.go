package backuprun

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Datenweg für backup.restore (S7, S8): Ein PC liest nur, was ein laufender
// Auftrag eines Admins für ihn nennt, und nur aus eigenen Ständen oder denen
// des alten PCs, den ein Admin ihm zugeordnet hat (S17). Für Letzteres muss
// der lokale Vermerk gelten. Jede Anfrage prüft das erneut; ist der Auftrag
// beendet, ist auch das Lesen zu.

// restore ist die Liste der erlaubten Chunks eines Auftrags. Sie liegt nur im
// Speicher und entsteht bei Bedarf neu, etwa nach einem Neustart.
type restore struct {
	chunks []backup.Hash // sortiert
	pc     backup.ID     // PC des Stands
	last   time.Time
}

var (
	errNoRestore   = fail(http.StatusNotFound, protocol.ErrCodeRestoreJob, "kein laufender Restore dieses PCs")
	errRestoreGone = fail(http.StatusNotFound, protocol.ErrCodeRestoreGone, "Stand oder Eintrag gibt es nicht mehr")
	errNotAllowed  = fail(http.StatusForbidden, protocol.ErrCodeRestoreNotAllowed, "Stand des alten PCs nur mit gültigem Vermerk aus restore-allow")
	errNoChunk     = fail(http.StatusNotFound, protocol.ErrCodeRestoreChunk, "Chunk nicht verfügbar")
)

// restoreJob prüft, dass job ein laufender Auftrag backup.restore des PCs
// ist, und liefert seine Parameter.
func (s *Service) restoreJob(ctx context.Context, agentID, job string) (p protocol.BackupRestoreParams, pc, snap backup.ID, err error) {
	if !protocol.ValidCommandID(job) {
		return p, pc, snap, errNoRestore
	}
	j, err := s.Store.GetJob(ctx, job)
	if errors.Is(err, store.ErrNotFound) {
		return p, pc, snap, errNoRestore
	}
	if err != nil {
		return p, pc, snap, err
	}
	// delivered zählt mit: Der Agent beginnt, sobald er den Auftrag
	// gespeichert hat, die Bestätigung kann danach kommen. Bleibt ein
	// Ergebnis ganz aus, endet das Lesen mit der längsten Laufzeit.
	open := j.Status == "delivered" || j.Status == string(protocol.AckAccepted)
	if j.AgentID != agentID || j.Command.Name != protocol.CmdBackupRestore || !open ||
		s.Now().Sub(j.Command.IssuedAt) > protocol.MaxCommandLifetime {
		return p, pc, snap, errNoRestore
	}
	if err := json.Unmarshal(j.Command.Params, &p); err != nil {
		return p, pc, snap, err
	}
	if pc, err = backup.ParseID(agentID); err != nil {
		return p, pc, snap, err
	}
	snap, err = backup.ParseID(p.Snapshot)
	return p, pc, snap, err
}

// restoreOwner meldet, ob der PC agent aus Ständen von owner lesen darf.
func (s *Service) restoreOwner(ctx context.Context, agent, owner backup.ID) error {
	if agent == owner {
		return nil
	}
	src, err := s.Store.RestoreSource(ctx, agent.String())
	if errors.Is(err, store.ErrNotFound) || (err == nil && src.SourceID != owner.String()) {
		return errRestoreGone // wie ein Stand, den es nicht gibt
	}
	if err != nil {
		return err
	}
	a, err := s.Store.GetAgent(ctx, agent.String())
	if err != nil {
		return err
	}
	if !a.RestoreUntil.After(s.Now()) {
		return errNotAllowed
	}
	return nil
}

// RestoreList schreibt die Liste des Auftrags. Mit begin meldet es, dass
// alles geprüft ist und die Antwort beginnt; w liefert es erst dann. Bricht
// das Schreiben danach ab, fehlt der Liste die Endzeile, und der Agent
// verwirft sie.
func (s *Service) RestoreList(ctx context.Context, agentID, job string, begin func() io.Writer) error {
	p, pc, snap, err := s.restoreJob(ctx, agentID, job)
	if err != nil {
		return err
	}
	b, err := policy.BackupForAgent(ctx, s.Store, agentID)
	if err != nil {
		return err
	}
	if !b.Active() {
		return fail(http.StatusForbidden, protocol.ErrCodeBackupOff, "Sicherung für diesen PC nicht eingeschaltet")
	}
	s.Log.Info("Restore: Liste angefordert", "agent", agentID, "auftrag", job, "stand", p.Snapshot, "eintrag", p.Entry)
	return s.Read(ctx, func(rs *repo.Store) error {
		return s.restoreList(ctx, rs, job, pc, snap, p.Entry, begin)
	})
}

func (s *Service) restoreList(ctx context.Context, rs *repo.Store, job string, pc, snap backup.ID, entry uint64, begin func() io.Writer) error {
	head, err := rs.Repo.ReadSnapshot(snap)
	if errors.Is(err, repo.ErrNotFound) {
		return errRestoreGone
	}
	if err != nil {
		return err
	}
	if err := s.restoreOwner(ctx, pc, head.PC); err != nil {
		return err
	}
	plan, err := backuprepo.PlanRestore(ctx, rs, head.PC, snap, entry)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) || errors.Is(err, backuprepo.ErrNoEntry) || errors.Is(err, backuprepo.ErrNotRestorable) {
			return errRestoreGone
		}
		return err
	}
	bw := bufio.NewWriterSize(begin(), 256<<10)
	chunks, err := plan.Write(ctx, rs, bw)
	if err != nil {
		return err
	}
	// Erst merken, dann die letzten Bytes schicken: Der Agent fragt sofort
	// nach dem ersten Chunk.
	s.mu.Lock()
	s.restores[job] = &restore{chunks: chunks, pc: head.PC, last: s.Now()}
	s.mu.Unlock()
	return bw.Flush()
}

// RestoreChunk liefert einen Chunk aus der Liste des Auftrags.
func (s *Service) RestoreChunk(ctx context.Context, agentID, job, hash string) ([]byte, error) {
	p, pc, snap, err := s.restoreJob(ctx, agentID, job)
	if err != nil {
		return nil, err
	}
	h, err := backup.ParseHash(hash)
	if err != nil {
		return nil, errNoChunk
	}
	var data []byte
	err = s.Read(ctx, func(rs *repo.Store) error {
		chunks, owner, ok := s.restoreChunks(job)
		if !ok {
			if err := s.restoreList(ctx, rs, job, pc, snap, p.Entry, func() io.Writer { return io.Discard }); err != nil {
				return err
			}
			chunks, _, _ = s.restoreChunks(job)
		} else if err := s.restoreOwner(ctx, pc, owner); err != nil {
			return err
		}
		if !backuprepo.HasChunk(chunks, h) {
			return errNoChunk
		}
		var err error
		data, err = rs.Load(ctx, h)
		if errors.Is(err, repo.ErrNotFound) || errors.Is(err, repo.ErrCorrupt) || errors.Is(err, repo.ErrHashMismatch) {
			s.Log.Warn("Restore: Chunk nicht lesbar", "agent", agentID, "auftrag", job, "chunk", hash, "err", err)
			return errNoChunk
		}
		return err
	})
	return data, err
}

func (s *Service) restoreChunks(job string) ([]backup.Hash, backup.ID, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.restores[job]
	if x == nil {
		return nil, backup.ID{}, false
	}
	x.last = s.Now()
	return x.chunks, x.pc, true
}
