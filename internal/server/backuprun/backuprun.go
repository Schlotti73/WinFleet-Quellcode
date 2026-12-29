// Package backuprun nimmt Sicherungsläufe der PCs an (S7, B3 Teil 2): Lauf
// beginnen, Hashes abgleichen, Packs annehmen, Stand abschließen, Lauf
// beenden.
//
// Das Repository öffnet der Dienst erst mit dem ersten Lauf, unter der
// Sperre der Wartung (backuprepo.Lock), und schließt es wieder, wenn eine
// Weile kein Lauf mehr da ist. Aufräumen, Prüfung und Neuaufbau des Index
// laufen so nie zugleich mit einer Sicherung; die Wartung des Dienstes
// versucht es in 5 Minuten erneut.
//
// Grenzen: höchstens MaxRuns Läufe gleichzeitig (I17), unter 5 % freiem
// Platz keine neuen Sicherungen (S10), Höchstmenge je Lauf (I23), nur PCs
// mit aktiver Sicherungs-Policy (E21, I5), Abgleich und Abschluss nur mit
// eigenen Chunks (I12).
package backuprun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Vorgaben.
const (
	DefaultMaxRuns  = 2                // I17
	DefaultIdle     = 30 * time.Minute // Lauf ohne Anfrage gilt danach als abgebrochen
	DefaultHold     = 2 * time.Minute  // so lange bleibt das Repository ohne Lauf offen
	ShutdownGrace   = 20 * time.Second // I18: laufende Packs bekommen so lange
	DefaultMinLimit = 20e9             // I23: mindestens 20 GB je Lauf
	LimitFactor     = 3                // I23: das Dreifache des Üblichen
	LimitHistory    = 14               // I23: Median der letzten bis zu 14 Läufe
	// MaxHavePerRun begrenzt den Abgleich je Lauf (S7: nur im Umfang der
	// Daten, die der Lauf liest); bei Ø 512 KiB etwa 25 TB.
	MaxHavePerRun = 50_000_000
)

// Error ist eine Ablehnung mit HTTP-Status und Code aus protocol.
type Error struct {
	Status     int
	Code       string
	Msg        string
	RetryAfter int // Sekunden, nur bei busy
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(status int, code, format string, a ...any) *Error {
	return &Error{Status: status, Code: code, Msg: fmt.Sprintf(format, a...)}
}

func busy(msg string) *Error {
	return &Error{Status: http.StatusConflict, Code: protocol.ErrCodeBackupBusy, Msg: msg, RetryAfter: protocol.BackupRetryAfter}
}

var errUnknownRun = fail(http.StatusNotFound, protocol.ErrCodeBackupRun, "Lauf unbekannt oder beendet")

// Service nimmt Läufe an. Sicher für gleichzeitige Nutzung.
type Service struct {
	Data  string
	Store *store.Store
	Log   *slog.Logger
	Now   func() time.Time

	MaxRuns int
	// MinLimit ist die kleinste Höchstmenge je Lauf (I23).
	MinLimit int64
	Idle     time.Duration
	Hold     time.Duration
	// SpaceFull ist der Anteil freien Platzes, unter dem keine neuen
	// Sicherungen angenommen werden (S10).
	SpaceFull float64
	// DiskSpace misst den Platz; Tests setzen eine eigene Messung.
	DiskSpace func(path string) (free, total uint64, err error)

	mu      sync.Mutex
	rs      *repo.Store
	unlock  func()
	idleAt  time.Time // seit wann kein Lauf mehr da ist
	dirty   bool      // Stände geändert: health.json beim Schließen neu
	runs    map[string]*run
	closing bool
	active  int // laufende Anfragen; das Repository schließt nur bei 0
	// restores sind die Listen laufender Aufträge backup.restore (restore.go).
	restores map[string]*restore
	// writing: Eine Änderung aus dem Webinterface läuft (Write); solange
	// beginnt kein Lauf.
	writing bool
	// filesWake weckt IndexFiles nach geänderten Ständen (I25).
	filesWake chan struct{}
}

type run struct {
	id    string
	agent string
	pc    backup.ID
	limit int64

	// Für die Anzeige (progress.go), nach Begin unverändert.
	trigger  string
	started  time.Time
	first    bool  // noch kein Stand
	before   int64 // dann: in früheren Läufen hochgeladen
	lastSize int64 // Größe des letzten Stands
	track    tracker

	mu       sync.Mutex // eine Anfrage je Lauf zugleich
	sess     *repo.Session
	last     time.Time
	uploaded int64
	have     int64
	ended    bool
}

// New setzt die Vorgaben.
func New(data string, st *store.Store, log *slog.Logger) *Service {
	return &Service{Data: data, Store: st, Log: log, Now: time.Now, MaxRuns: DefaultMaxRuns, MinLimit: DefaultMinLimit, Idle: DefaultIdle,
		Hold: DefaultHold, SpaceFull: backuprepo.SpaceFull, DiskSpace: backuprepo.DiskSpace, runs: map[string]*run{}, restores: map[string]*restore{}, filesWake: make(chan struct{}, 1)}
}

// Start beendet Läufe, die beim letzten Beenden des Dienstes noch liefen,
// und räumt danach regelmäßig auf, bis ctx endet.
func (s *Service) Start(ctx context.Context) {
	if n, err := s.Store.AbortRunningBackups(ctx, "server_restart", "Server neu gestartet", s.Now()); err != nil {
		s.Log.Warn("Sicherung: alte Läufe beenden", "err", err)
	} else if n > 0 {
		s.Log.Info("Sicherung: Läufe vom letzten Start beendet", "läufe", n)
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Sweep(ctx)
			}
		}
	}()
}

// enter zählt eine Anfrage: Solange sie läuft, bleibt das Repository offen,
// und Close wartet auf sie.
func (s *Service) enter() (*repo.Store, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, busy("Server wird beendet")
	}
	s.active++
	return s.rs, nil
}

func (s *Service) leave() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

// Begin beginnt einen Lauf für den PC.
func (s *Service) Begin(ctx context.Context, agentID string, req protocol.BackupBeginRequest) (protocol.BackupBeginResponse, error) {
	var resp protocol.BackupBeginResponse
	b, err := policy.BackupForAgent(ctx, s.Store, agentID)
	if err != nil {
		return resp, err
	}
	if !b.Active() {
		return resp, fail(http.StatusForbidden, protocol.ErrCodeBackupOff, "Sicherung für diesen PC nicht eingeschaltet")
	}
	if req.PolicyVersion != b.Policy.Version {
		return resp, fail(http.StatusConflict, protocol.ErrCodeBackupPolicy, "Sicherungs-Policy geändert, bitte neu holen")
	}
	pc, err := backup.ParseID(agentID)
	if err != nil {
		return resp, err
	}
	if _, err := s.enter(); err != nil {
		return resp, err
	}
	defer s.leave()

	limit, err := s.limitFor(ctx, agentID)
	if err != nil {
		return resp, err
	}
	last, err := s.Store.LastBackupDone(ctx, agentID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return resp, err
	}
	first := errors.Is(err, store.ErrNotFound)
	var before int64
	if first {
		if before, err = s.Store.BackupUploadedTotal(ctx, agentID); err != nil {
			return resp, err
		}
	}
	now := s.Now()

	// Ein neuer Lauf ersetzt einen alten desselben PCs, etwa nach einem
	// Neustart des Agents. Hochgeladenes bleibt. Erst den Lauf sperren,
	// dann s.mu, wie bei allen anderen Anfragen.
	s.mu.Lock()
	var old []*run
	for _, r := range s.runs {
		if r.agent == agentID {
			old = append(old, r)
		}
	}
	s.mu.Unlock()
	for _, r := range old {
		s.drop(r)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writing {
		return resp, busy("Stände werden gerade im Webinterface geändert")
	}
	for _, r := range s.runs {
		if r.agent == agentID {
			return resp, busy("ein Lauf dieses PCs beginnt gerade")
		}
	}
	if len(s.runs) >= s.MaxRuns {
		return resp, busy(fmt.Sprintf("schon %d Sicherungen laufen", len(s.runs)))
	}
	if err := s.openLocked(ctx); err != nil {
		return resp, err
	}
	if err := s.checkSpace(); err != nil {
		return resp, err
	}
	r := &run{id: protocol.NewID(), agent: agentID, pc: pc, limit: limit, sess: s.rs.NewSession(), last: now,
		trigger: req.Trigger, started: now, first: first, before: before, lastSize: last.Size}
	r.track.upload(0, 0, now)
	if err := s.Store.StartBackupRun(ctx, store.BackupRun{ID: r.id, AgentID: agentID, Trigger: req.Trigger, CommandID: req.CommandID,
		PolicyVersion: req.PolicyVersion, StartedAt: now, LimitBytes: limit}); err != nil {
		return resp, err
	}
	s.runs[r.id] = r
	s.Log.Info("Sicherung begonnen", "agent", agentID, "lauf", r.id, "auslöser", req.Trigger, "höchstmenge", limit)
	return protocol.BackupBeginResponse{RunID: r.id, LastManifest: last.ManifestSHA256, LimitBytes: limit}, nil
}

// limitFor ist die Höchstmenge je Lauf (I23): 0 beim ersten Lauf, sonst das
// Dreifache des Medians der letzten Läufe, mindestens 20 GB.
// Nach einer Freigabe gilt bis zum nächsten Stand nur der Platz.
func (s *Service) limitFor(ctx context.Context, agentID string) (int64, error) {
	if released, err := s.Store.BackupReleased(ctx, agentID); err != nil || released {
		return 0, err
	}
	h, err := s.Store.BackupUploadHistory(ctx, agentID, LimitHistory)
	if err != nil || len(h) == 0 {
		return 0, err
	}
	return max(LimitFactor*median(h), s.MinLimit), nil
}

func median(v []int64) int64 {
	v = slices.Clone(v)
	slices.Sort(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// openLocked öffnet das Repository unter der Sperre der Wartung.
func (s *Service) openLocked(ctx context.Context) error {
	if s.rs != nil {
		return nil
	}
	unlock, err := backuprepo.Lock(s.Data)
	if errors.Is(err, backuprepo.ErrBusy) {
		return busy("Wartung des Repositorys läuft")
	}
	if err != nil {
		return err
	}
	rs, _, rebuilt, err := backuprepo.Open(ctx, s.Data)
	if err != nil {
		unlock()
		s.Log.Warn("Sicherung: Repository nicht verfügbar", "err", err)
		return fail(http.StatusServiceUnavailable, protocol.ErrCodeBackupRepo, "Repository nicht verfügbar")
	}
	if rebuilt != nil {
		s.Log.Info("Sicherung: Index neu aufgebaut", "packs", rebuilt.Packs, "stände", rebuilt.Snapshots, "beschädigte_packs", rebuilt.DamagedPacks, "beschädigte_stände", rebuilt.DamagedSnapshots)
	}
	s.rs, s.unlock = rs, unlock
	return nil
}

// checkSpace lehnt unter SpaceFull freiem Platz ab (S10). Ohne Messung
// geht es weiter; die Warnung kommt über health.json.
func (s *Service) checkSpace() error {
	free, total, err := s.DiskSpace(s.rs.Repo.Root())
	if err != nil || total == 0 {
		return nil
	}
	if float64(free)/float64(total) < s.SpaceFull {
		return fail(http.StatusInsufficientStorage, protocol.ErrCodeBackupNoSpace,
			"unter %.0f %% frei auf dem Laufwerk des Repositorys", s.SpaceFull*100)
	}
	return nil
}

// get liefert den Lauf, aber nur seinem PC, und sperrt ihn.
func (s *Service) get(agentID, runID string) (*run, *repo.Store, error) {
	rs, err := s.enter()
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	r := s.runs[runID]
	s.mu.Unlock()
	if r == nil || r.agent != agentID {
		s.leave()
		return nil, nil, errUnknownRun
	}
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		s.leave()
		return nil, nil, errUnknownRun
	}
	r.last = s.Now()
	return r, rs, nil
}

func (s *Service) release(r *run) {
	r.mu.Unlock()
	s.leave()
}

func toHashes(in []string) ([]backup.Hash, error) {
	out := make([]backup.Hash, len(in))
	for i, h := range in {
		var err error
		if out[i], err = backup.ParseHash(h); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Have meldet, welche Chunks dem PC fehlen (I12). Vorhandene vermerkt er
// für den Lauf, damit sie bis zum Abschluss als eigen gelten, auch wenn
// das Aufräumen zwischen zwei Fenstern einen alten Stand entfernt.
func (s *Service) Have(ctx context.Context, agentID, runID string, req protocol.BackupHaveRequest) (protocol.BackupHaveResponse, error) {
	r, rs, err := s.get(agentID, runID)
	if err != nil {
		return protocol.BackupHaveResponse{}, err
	}
	defer s.release(r)
	if r.have+int64(len(req.Hashes)) > MaxHavePerRun {
		return protocol.BackupHaveResponse{}, fail(http.StatusConflict, protocol.ErrCodeBackupLimit, "zu viele Abgleiche in diesem Lauf")
	}
	r.have += int64(len(req.Hashes))
	hs, err := toHashes(req.Hashes)
	if err != nil {
		return protocol.BackupHaveResponse{}, fail(http.StatusBadRequest, protocol.ErrCodeBackupData, "%v", err)
	}
	got, err := rs.Index.HaveFor(ctx, r.pc, hs)
	if err != nil {
		return protocol.BackupHaveResponse{}, err
	}
	resp := protocol.BackupHaveResponse{Missing: []int{}}
	var present []backup.Hash
	for i, ok := range got {
		if ok {
			present = append(present, hs[i])
		} else {
			resp.Missing = append(resp.Missing, i)
		}
	}
	if err := rs.Index.AddPending(ctx, r.pc, present, s.Now()); err != nil {
		return protocol.BackupHaveResponse{}, err
	}
	return resp, nil
}

// Pack nimmt einen hochgeladenen Pack an. Jeder Hash wird geprüft (S7);
// ein falscher weist den ganzen Pack ab, schon gespeicherte Chunks davor
// bleiben aber im offenen Pack des Servers.
func (s *Service) Pack(ctx context.Context, agentID, runID string, body io.Reader) (protocol.BackupPackResponse, error) {
	var resp protocol.BackupPackResponse
	r, rs, err := s.get(agentID, runID)
	if err != nil {
		return resp, err
	}
	defer s.release(r)
	if err := s.checkSpace(); err != nil {
		s.endLocked(ctx, r, store.BackupAborted, protocol.ErrCodeBackupNoSpace, "kein Platz mehr")
		return resp, err
	}
	pr := protocol.NewBackupPackReader(body)
	var hashes []backup.Hash
	var bytes, stored int64
	var storedN int
	var halt bool
	for {
		c, err := pr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return resp, fail(http.StatusBadRequest, protocol.ErrCodeBackupData, "%v", err)
		}
		if r.limit > 0 && r.uploaded+bytes+int64(len(c.Data)) > r.limit {
			halt = true
			break
		}
		typ := repo.BlobData
		if c.Kind == protocol.BackupChunkManifest {
			typ = repo.BlobManifest
		}
		h := backup.Hash(c.Hash)
		ok, err := r.sess.Put(ctx, typ, h, c.Data)
		if err != nil {
			return resp, err
		}
		if ok {
			stored += int64(len(c.Data))
			storedN++
		}
		hashes = append(hashes, h)
		bytes += int64(len(c.Data))
	}
	if err := rs.Index.AddPending(ctx, r.pc, hashes, s.Now()); err != nil {
		return resp, err
	}
	r.uploaded += bytes
	r.track.upload(bytes, stored, s.Now())
	if err := s.Store.AddBackupUpload(ctx, r.id, int64(len(hashes)), bytes, stored); err != nil {
		return resp, err
	}
	if halt {
		s.Log.Warn("Sicherung angehalten: Höchstmenge je Lauf erreicht", "agent", agentID, "lauf", r.id, "höchstmenge", r.limit)
		s.endLocked(ctx, r, store.BackupHalted, protocol.ErrCodeBackupLimit,
			fmt.Sprintf("Höchstmenge von %s erreicht", backuprepo.GB(r.limit)))
		return resp, fail(http.StatusConflict, protocol.ErrCodeBackupLimit, "Höchstmenge je Lauf erreicht, Lauf angehalten")
	}
	return protocol.BackupPackResponse{Chunks: len(hashes), Stored: storedN, Uploaded: r.uploaded}, nil
}

// Commit schließt den Stand ab: offenen Pack ablegen, Manifest prüfen
// (eigener PC, nur eigene Chunks), Stand eintragen. Danach ist der Lauf
// beendet.
func (s *Service) Commit(ctx context.Context, agentID, runID string, req protocol.BackupCommitRequest) (protocol.BackupCommitResponse, error) {
	var resp protocol.BackupCommitResponse
	r, rs, err := s.get(agentID, runID)
	if err != nil {
		return resp, err
	}
	defer s.release(r)
	man, err := toHashes(req.Manifest)
	if err != nil {
		return resp, fail(http.StatusBadRequest, protocol.ErrCodeBackupData, "%v", err)
	}
	if err := r.sess.Flush(ctx); err != nil {
		return resp, err
	}
	now := s.Now()
	snap, sum, err := rs.CommitAs(ctx, r.pc, man, now)
	if err != nil {
		if ctx.Err() != nil {
			return resp, err
		}
		// Ein ungültiges Manifest beendet den Lauf; der nächste lädt nur,
		// was fehlt.
		s.Log.Warn("Sicherung: Stand abgelehnt", "agent", agentID, "lauf", r.id, "err", err)
		s.endLocked(ctx, r, store.BackupFailed, protocol.ErrCodeBackupData, err.Error())
		if dataError(err) {
			return resp, fail(http.StatusBadRequest, protocol.ErrCodeBackupData, "%v", err)
		}
		return resp, err
	}
	s.saveReport(ctx, r, req.Report, true)
	if err := s.Store.FinishBackupRun(ctx, r.id, snap.ID.String(), sum.String(), snap.Files, snap.Size, now); err != nil {
		s.Log.Error("Sicherung: Lauf abschließen", "lauf", r.id, "err", err)
	}
	r.ended = true
	s.mu.Lock()
	delete(s.runs, r.id)
	s.dirty = true
	s.mu.Unlock()
	s.wakeFiles()
	s.Log.Info("Sicherung abgeschlossen", "agent", agentID, "lauf", r.id, "stand", snap.ID, "dateien", snap.Files,
		"größe", snap.Size, "hochgeladen", r.uploaded)
	return protocol.BackupCommitResponse{Snapshot: snap.ID.String(), ManifestSHA256: sum.String(), Files: snap.Files, Size: snap.Size}, nil
}

// dataError meldet Fehler, die am gesendeten Stand liegen.
func dataError(err error) bool {
	return errors.Is(err, repo.ErrNotOwn) || errors.Is(err, repo.ErrForeignPC) || errors.Is(err, manifest.ErrFormat) ||
		errors.Is(err, repo.ErrHashMismatch) || errors.Is(err, repo.ErrCorrupt) || errors.Is(err, repo.ErrNotFound)
}

// End beendet einen Lauf ohne Stand. Hochgeladenes bleibt.
func (s *Service) End(ctx context.Context, agentID, runID string, req protocol.BackupEndRequest) error {
	r, _, err := s.get(agentID, runID)
	if err != nil {
		return err
	}
	defer s.release(r)
	status := store.BackupAborted
	if req.Status == protocol.BackupEndFailed {
		status = store.BackupFailed
	}
	s.Log.Info("Sicherung beendet ohne Stand", "agent", agentID, "lauf", r.id, "status", req.Status, "grund", req.Reason)
	s.saveReport(ctx, r, req.Report, false)
	s.endLocked(ctx, r, status, req.Reason, req.Detail)
	return nil
}

// saveReport legt den Bericht zum Lauf. Ein Fehler kostet nur den Bericht,
// nicht den Stand. done: Der Lauf ist abgeschlossen, der Bericht vollständig.
func (s *Service) saveReport(ctx context.Context, r *run, rep *protocol.BackupReport, done bool) {
	if rep == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	b, err := json.Marshal(rep)
	if err == nil {
		err = s.Store.SetBackupReport(ctx, r.id, b)
	}
	if err != nil {
		s.Log.Warn("Sicherung: Bericht speichern", "lauf", r.id, "err", err)
	}
	// Wartende Markierungen zur Bestätigung (I13, Quelle 3).
	if err := s.Store.NoteBackupMarkers(ctx, r.agent, rep.Markers, done, s.Now()); err != nil {
		s.Log.Warn("Sicherung: Markierungen aus dem Bericht", "lauf", r.id, "err", err)
	}
}

// endLocked legt den offenen Pack ab und beendet den Lauf; r.mu ist
// gesperrt.
func (s *Service) endLocked(ctx context.Context, r *run, status, reason, detail string) {
	if err := r.sess.Flush(ctx); err != nil {
		s.Log.Warn("Sicherung: offenen Pack ablegen", "lauf", r.id, "err", err)
		r.sess.Abort()
	}
	r.ended = true
	if err := s.Store.EndBackupRun(context.WithoutCancel(ctx), r.id, status, reason, detail, s.Now()); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Error("Sicherung: Lauf beenden", "lauf", r.id, "err", err)
	}
	s.mu.Lock()
	delete(s.runs, r.id)
	s.mu.Unlock()
}

// drop beendet einen Lauf, der durch einen neuen desselben PCs ersetzt
// wird. Die Zeile in der Datenbank beendet StartBackupRun.
func (s *Service) drop(r *run) {
	r.mu.Lock()
	if !r.ended {
		if err := r.sess.Flush(context.Background()); err != nil {
			r.sess.Abort()
		}
		r.ended = true
	}
	r.mu.Unlock()
	s.mu.Lock()
	delete(s.runs, r.id)
	s.mu.Unlock()
}

// Sweep beendet Läufe ohne Anfrage seit Idle und schließt das Repository,
// wenn seit Hold kein Lauf mehr da ist.
func (s *Service) Sweep(ctx context.Context) {
	now := s.Now()
	s.mu.Lock()
	var idle []*run
	for _, r := range s.runs {
		idle = append(idle, r)
	}
	s.mu.Unlock()
	for _, r := range idle {
		if !r.mu.TryLock() {
			continue // gerade in Benutzung
		}
		// Auch eine Fortschrittsmeldung hält den Lauf am Leben.
		last := r.last
		if at := r.track.lastReport(); at.After(last) {
			last = at
		}
		if !r.ended && now.Sub(last) > s.Idle {
			s.Log.Info("Sicherung: Lauf ohne Meldung beendet", "agent", r.agent, "lauf", r.id)
			s.endLocked(ctx, r, store.BackupAborted, "timeout", "keine Meldung des Agents")
		}
		r.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for job, x := range s.restores {
		if now.Sub(x.last) > s.Idle {
			delete(s.restores, job)
		}
	}
	switch {
	case s.rs == nil || len(s.runs) > 0 || s.active > 0:
		s.idleAt = time.Time{}
	case s.idleAt.IsZero():
		s.idleAt = now
	case now.Sub(s.idleAt) >= s.Hold:
		s.closeLocked(ctx)
	}
}

// closeLocked schreibt nach geänderten Ständen health.json und gibt
// Repository und Sperre frei; s.mu ist gesperrt, kein Lauf und keine
// Anfrage mehr da.
func (s *Service) closeLocked(ctx context.Context) {
	if s.dirty {
		if err := backuprepo.UpdateHealth(ctx, s.Data, s.rs, s.Now()); err != nil && ctx.Err() == nil {
			s.Log.Warn("Sicherung: Befunde speichern", "err", err)
		}
		s.dirty = false
	}
	s.rs.Index.Close()
	s.unlock()
	s.rs, s.unlock, s.idleAt = nil, nil, time.Time{}
}

// Close beendet den Dienst (I18): keine neuen Anfragen, laufende bekommen
// ShutdownGrace, danach werden offene Packs abgelegt und alle Läufe als
// abgebrochen beendet.
func (s *Service) Close(ctx context.Context) {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	deadline := time.Now().Add(ShutdownGrace)
	for {
		s.mu.Lock()
		n := s.active
		s.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			s.Log.Warn("Sicherung: Anfragen beim Beenden nicht fertig", "anfragen", n)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.mu.Lock()
	runs := make([]*run, 0, len(s.runs))
	for _, r := range s.runs {
		runs = append(runs, r)
	}
	s.mu.Unlock()
	for _, r := range runs {
		if !r.mu.TryLock() {
			continue // hängt noch in einer Anfrage; der Start beendet ihn
		}
		if !r.ended {
			s.endLocked(ctx, r, store.BackupAborted, "server_stop", "Server beendet")
		}
		r.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rs != nil && len(s.runs) == 0 && s.active == 0 {
		s.closeLocked(ctx)
	}
}

// Running zählt die laufenden Sicherungen.
func (s *Service) Running() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.runs)
}
