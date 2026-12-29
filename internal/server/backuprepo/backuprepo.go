// Package backuprepo verbindet den Server mit dem Repository der
// Datensicherung (B3): Pfad und Schlüssel im Datenordner, Einrichtung mit
// Wiederherstellungscode und Druckblatt, Markierungsdateien und die Prüfung
// beim Start.
//
// Im Datenordner:
//
//	backup/repo.json   Pfad und ID des Repositorys, Verschlüsselung, Einrichtung abgeschlossen
//	backup/repo.key    Schlüssel des Repositorys (I4), kommt in die .wfbak (I2)
//	backup.db          Index (S12), nicht in der .wfbak
//
// Speicherort und Verschlüsselung ändern sich nur über die Kommandozeile
// (I6).
package backuprepo

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

// Dateien im Datenordner.
const (
	ConfigFile = "backup/repo.json"
	KeyFile    = "backup/repo.key"
	IndexFile  = "backup.db"
)

// Fehler, die Aufrufer unterscheiden müssen.
var (
	ErrNotConfigured = errors.New("kein Repository eingerichtet (backup-repo init)")
	ErrUnconfirmed   = errors.New("Einrichtung des Repositorys nicht abgeschlossen: Code mit backup-repo verify-code erneut eingeben")
	ErrWrongRepo     = errors.New("im Ordner liegt ein anderes Repository oder keins")
)

// Config steht in backup/repo.json.
type Config struct {
	Path      string     `json:"path"`
	ID        backup.ID  `json:"id"`
	Encrypt   bool       `json:"encrypt"`
	Confirmed bool       `json:"confirmed"` // Code nach dem Einrichten erneut eingegeben (I11)
	Created   time.Time  `json:"created"`
	Copies    []CopyInfo `json:"copies,omitempty"` // zweite Kopien (I9), letzter Lauf je Ziel
	// GuardianKey ist der öffentliche Teil des Schlüsselpaars für die
	// Guardian-Zertifikate (I24), 64 Hex-Zeichen; er kommt in die
	// Sicherungs-Policy. Leer bei einem Repository von vor I24.
	GuardianKey string `json:"guardian_key,omitempty"`
}

func p(data, rel string) string { return filepath.Join(data, filepath.FromSlash(rel)) }

// LoadConfig liest die Einrichtung, ErrNotConfigured ohne sie.
func LoadConfig(data string) (Config, error) {
	b, err := os.ReadFile(p(data, ConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, ErrNotConfigured
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	if c.Path == "" || c.ID.IsZero() {
		return Config{}, fmt.Errorf("%s unvollständig", ConfigFile)
	}
	return c, nil
}

func saveConfig(data string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p(data, ConfigFile), append(b, '\n'))
}

// writeFile schreibt über eine temporäre Datei mit fsync.
func writeFile(dst string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func loadKey(data string) (repo.Key, error) {
	b, err := os.ReadFile(p(data, KeyFile))
	if err != nil {
		return repo.Key{}, fmt.Errorf("Schlüssel des Repositorys: %w", err)
	}
	var k repo.Key
	if len(b) != len(k) {
		return repo.Key{}, fmt.Errorf("%s hat %d statt %d Byte", KeyFile, len(b), len(k))
	}
	copy(k[:], b)
	return k, nil
}

// Init legt das Repository in path an (S3, I6). Den Ordner schützt es wie
// den Datenordner, denn sonst könnte jeder Nutzer am Server-PC Packs
// löschen. Den Schlüssel legt es in den Datenordner (I4), die Markierungen
// in beide Ordner (I13). Die Einrichtung ist erst abgeschlossen, wenn der
// Code mit Confirm erneut eingegeben wurde (I11).
//
// Der Aufrufer muss den Datenordner vorher geschützt haben.
func Init(data, path string, now time.Time) (Config, string, error) {
	if _, err := LoadConfig(data); err == nil {
		return Config{}, "", errors.New("es ist schon ein Repository eingerichtet; umziehen mit backup-repo move")
	} else if !errors.Is(err, ErrNotConfigured) {
		return Config{}, "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Config{}, "", err
	}
	if inside(data, abs) {
		return Config{}, "", errors.New("das Repository darf nicht im Datenordner liegen")
	}
	if entries, err := os.ReadDir(abs); err == nil && len(entries) > 0 {
		return Config{}, "", fmt.Errorf("%s ist nicht leer", abs)
	}
	if err := datadir.Protect(abs); err != nil {
		return Config{}, "", fmt.Errorf("Repository-Ordner schützen: %w", err)
	}
	if err := forgetRepo(data); err != nil {
		return Config{}, "", err
	}
	r, key, code, err := repo.Init(abs, now)
	if err != nil {
		return Config{}, "", err
	}
	if err := writeFile(p(data, KeyFile), key[:]); err != nil {
		return Config{}, "", err
	}
	if err := EnsureMarker(abs, MarkerRepo); err != nil {
		return Config{}, "", err
	}
	if err := EnsureMarker(data, MarkerData); err != nil {
		return Config{}, "", err
	}
	c := Config{Path: abs, ID: r.ID(), Encrypt: true, Created: now.UTC()}
	if pub, err := r.GuardianPublic(); err == nil {
		c.GuardianKey = hex.EncodeToString(pub[:])
	}
	if err := saveConfig(data, c); err != nil {
		return Config{}, "", err
	}
	return c, code, nil
}

// forgetRepo verwirft, was von einem früheren Repository übrig ist: seine
// Zahlen und Befunde (HealthFile), die sonst die Seite Speicher weiter
// zeigt, und den Stand von Aufräumen und Prüfung, damit der Dienst beides
// für das neue gleich ausführt. Der Stand der .wfbak bleibt; backup.db
// ersetzt Open.
func forgetRepo(data string) error {
	if err := os.Remove(p(data, HealthFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	st, err := LoadState(data)
	if err != nil {
		return err
	}
	n := len(st)
	for _, task := range Requestable {
		delete(st, task)
	}
	if len(st) == n {
		return nil
	}
	return SaveState(data, st)
}

// inside meldet, ob path im Ordner dir oder dir selbst ist.
func inside(dir, path string) bool {
	d, err1 := filepath.Abs(dir)
	q, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(d, q)
	if err != nil {
		return false // anderes Laufwerk
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func openRepo(data string, c Config) (*repo.Repo, error) {
	key, err := loadKey(data)
	if err != nil {
		return nil, err
	}
	r, err := repo.Open(c.Path, &key)
	if err != nil {
		if errors.Is(err, repo.ErrNotRepo) {
			return nil, fmt.Errorf("%w: %s", ErrWrongRepo, c.Path)
		}
		return nil, err
	}
	if r.ID() != c.ID {
		return nil, fmt.Errorf("%w: %s enthält %s statt %s", ErrWrongRepo, c.Path, r.ID(), c.ID)
	}
	r.Encrypt = c.Encrypt
	return r, nil
}

// VerifyCode prüft einen eingegebenen Code (backup-repo verify-code, I10).
// Ist die Einrichtung noch offen, schließt ein richtiger Code sie ab
// (I11). confirmed meldet das.
func VerifyCode(data, code string) (confirmed bool, err error) {
	c, err := LoadConfig(data)
	if err != nil {
		return false, err
	}
	r, err := openRepo(data, c)
	if err != nil {
		return false, err
	}
	if err := r.VerifyCode(code); err != nil {
		return false, err
	}
	if c.Confirmed {
		return false, nil
	}
	c.Confirmed = true
	return true, saveConfig(data, c)
}

// AddGuardianKey rüstet das Schlüsselpaar für die Guardian-Zertifikate
// nach (I24, backup-repo guardian-key). Der Code wird geprüft wie bei
// verify-code; der private Teil ist danach nur mit ihm lesbar.
func AddGuardianKey(data, code string) (string, error) {
	c, err := LoadConfig(data)
	if err != nil {
		return "", err
	}
	r, err := openRepo(data, c)
	if err != nil {
		return "", err
	}
	if pub, err := r.GuardianPublic(); err == nil {
		return "", fmt.Errorf("das Repository hat schon einen Schlüssel für die Guardian-Zertifikate (%s…)", hex.EncodeToString(pub[:4]))
	} else if !errors.Is(err, repo.ErrNoGuardianKey) {
		return "", err
	}
	pub, err := r.AddGuardianKey(code)
	if err != nil {
		return "", err
	}
	c.GuardianKey = hex.EncodeToString(pub[:])
	return c.GuardianKey, saveConfig(data, c)
}

// GuardianKey liefert den öffentlichen Schlüssel für die Sicherungs-Policy.
// Fehlt er in backup/repo.json, etwa nach einem Restore einer älteren
// .wfbak, kommt er aus dem Repository und wird eingetragen. Leer, wenn das
// Repository keinen hat (repo.ErrNoGuardianKey).
func GuardianKey(data string) (string, error) {
	c, err := LoadConfig(data)
	if err != nil {
		return "", err
	}
	r, err := repo.Open(c.Path, nil)
	if err != nil {
		return "", err
	}
	if r.ID() != c.ID {
		return "", fmt.Errorf("%w: %s", ErrWrongRepo, c.Path)
	}
	pub, err := r.GuardianPublic()
	if err != nil {
		return "", err
	}
	k := hex.EncodeToString(pub[:])
	if c.GuardianKey != k {
		c.GuardianKey = k
		if err := saveConfig(data, c); err != nil {
			return "", err
		}
	}
	return k, nil
}

// SetEncrypt schaltet die Verschlüsselung für neue Packs und Stände (S13,
// nur per Kommandozeile, I6).
func SetEncrypt(data string, on bool) (Config, error) {
	c, err := LoadConfig(data)
	if err != nil {
		return Config{}, err
	}
	c.Encrypt = on
	return c, saveConfig(data, c)
}

// Open öffnet Repository und Index. Vor abgeschlossener Einrichtung kommt
// ErrUnconfirmed: Ohne nachgewiesenen Code soll nichts gesichert werden,
// was sich im Notfall nicht lesen ließe.
//
// Fehlt backup.db, etwa nach einem Restore der .wfbak, die den Index nicht
// enthält (I2), entsteht er aus dem Repository neu; der Bericht dazu kommt
// als rebuilt zurück, sonst nil. Liegt der Index vor, werden nur Packs
// nachgetragen, die nach einem Absturz fehlen.
func Open(ctx context.Context, data string) (s *repo.Store, c Config, rebuilt *repo.RebuildReport, err error) {
	c, err = LoadConfig(data)
	if err != nil {
		return nil, Config{}, nil, err
	}
	if !c.Confirmed {
		return nil, c, nil, ErrUnconfirmed
	}
	r, err := openRepo(data, c)
	if err != nil {
		return nil, c, nil, err
	}
	path := p(data, IndexFile)
	if _, err := os.Stat(path); err == nil {
		// Index einer älteren Version oder eines anderen Repositorys: Er
		// enthält nichts, was nicht aus dem Repository folgt, also neu.
		x, err := repo.OpenIndex(ctx, path, r.ID())
		switch {
		case errors.Is(err, repo.ErrIndexMismatch):
			for _, suffix := range []string{"", "-wal", "-shm"} {
				if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, c, nil, err
				}
			}
		case err != nil:
			return nil, c, nil, err
		default:
			x.Close()
		}
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		rep, err := rebuildIndex(ctx, r, path)
		if err != nil {
			return nil, c, nil, fmt.Errorf("Index neu aufbauen: %w", err)
		}
		rebuilt = &rep
	} else if err != nil {
		return nil, c, nil, err
	}
	x, err := repo.OpenIndex(ctx, path, r.ID())
	if err != nil {
		return nil, c, nil, err
	}
	s = repo.NewStore(r, x)
	if rebuilt == nil {
		if _, err := s.Reconcile(ctx); err != nil {
			x.Close()
			return nil, c, nil, fmt.Errorf("Index abgleichen: %w", err)
		}
	}
	return s, c, rebuilt, nil
}

// rebuildIndex baut den Index in einer eigenen Datei auf und benennt sie
// erst danach um: Ein abgebrochener Aufbau hinterlässt keinen halben Index,
// den der nächste Start für vollständig hielte.
func rebuildIndex(ctx context.Context, r *repo.Repo, path string) (repo.RebuildReport, error) {
	tmp := path + ".neu"
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(tmp + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return repo.RebuildReport{}, err
		}
	}
	x, err := repo.OpenIndex(ctx, tmp, r.ID())
	if err != nil {
		return repo.RebuildReport{}, err
	}
	rep, err := repo.NewStore(r, x).Rebuild(ctx)
	if cerr := x.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return rep, err
	}
	return rep, os.Rename(tmp, path)
}

// Problem ist ein Befund der Prüfung beim Start.
type Problem struct {
	What string
	Err  error
}

func (p Problem) String() string { return p.What + ": " + p.Err.Error() }

// StartupCheck legt die Markierungen an und prüft das Repository, bei
// jedem Start des Servers (I13, S3). Es bricht nichts ab: Fehlt F:, laufen
// Updates weiter, nur Sicherungen werden abgelehnt.
//
// Sie läuft, bevor die Ports öffnen, und darf deshalb nichts tun, was mit
// der Zahl der Packs wächst: Nach einem Update wartet der Hilfsprozess nur
// update.ReadyTimeout und springt dann zurück. Die Rechte aller Dateien
// prüft ProtectRepo.
func StartupCheck(data string) []Problem {
	var out []Problem
	if err := EnsureMarker(data, MarkerData); err != nil {
		out = append(out, Problem{"Markierung im Datenordner", err})
	}
	c, err := LoadConfig(data)
	if errors.Is(err, ErrNotConfigured) {
		return out
	}
	if err != nil {
		return append(out, Problem{"Einrichtung", err})
	}
	if !c.Confirmed {
		out = append(out, Problem{"Einrichtung", ErrUnconfirmed})
	}
	if _, err := openRepo(data, c); err != nil {
		return append(out, Problem{"Repository " + c.Path, err})
	}
	if err := EnsureMarker(c.Path, MarkerRepo); err != nil {
		out = append(out, Problem{"Markierung im Repository", err})
	}
	return out
}

// ProtectRepo stellt den Schutz des Repository-Ordners her und prüft die
// Rechte jeder Datei darin, bei jedem Start des Servers (S3). Bei 4 TB sind
// das rund 250.000 Packs; das dauert Minuten und läuft deshalb im
// Hintergrund, auch neben Sicherungen und Aufräumen. Liegt unter dem Pfad
// nicht das erwartete Repository, ändert es nichts; das meldet StartupCheck.
func ProtectRepo(data string) []Problem {
	c, err := LoadConfig(data)
	if err != nil {
		return nil
	}
	if _, err := openRepo(data, c); err != nil {
		return nil
	}
	if err := datadir.Protect(c.Path); err != nil {
		return []Problem{{"Rechte des Repository-Ordners", err}}
	}
	return nil
}

// Status ist der Stand für backup-repo status und später die Seite
// Speicher.
type Status struct {
	Config     Config
	Problems   []Problem
	Free       uint64
	Total      uint64
	Stats      *repo.Stats
	Pending    repo.Pending // wartet in der Karenz
	Damaged    []repo.DamagedSnapshot
	LastSample time.Time // letzte Stichprobe, null wenn keine
	LastStruct time.Time // letzte Strukturprüfung
	StatsError error
}

// GetStatus sammelt den Stand.
func GetStatus(ctx context.Context, data string) (Status, error) {
	c, err := LoadConfig(data)
	if err != nil {
		return Status{}, err
	}
	st := Status{Config: c, Problems: append(StartupCheck(data), ProtectRepo(data)...)}
	st.Free, st.Total, _ = DiskSpace(c.Path)
	s, _, _, err := Open(ctx, data)
	if err != nil {
		st.StatsError = err
		return st, nil
	}
	defer s.Index.Close()
	stats, err := s.Stats(ctx)
	if err == nil {
		st.Stats = &stats
		st.Pending, err = s.PendingDeletion(ctx)
	}
	if err == nil {
		st.Damaged, err = s.DamagedSnapshots(ctx)
	}
	if err == nil {
		st.LastSample, st.LastStruct, err = s.LastChecks(ctx)
	}
	st.StatsError = err
	return st, nil
}
