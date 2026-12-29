package backuprepo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
)

func setup(t *testing.T) (data, repoPath string) {
	t.Helper()
	base := t.TempDir()
	data = filepath.Join(base, "data")
	if err := datadir.Protect(data); err != nil {
		t.Fatal(err)
	}
	return data, filepath.Join(base, "repo")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func initConfirmed(t *testing.T) (data, repoPath, code string) {
	t.Helper()
	data, repoPath = setup(t)
	_, code, err := Init(data, repoPath, now)
	must(t, err)
	_, err = VerifyCode(data, code)
	must(t, err)
	return data, repoPath, code
}

func TestInitConfirmOpen(t *testing.T) {
	data, repoPath := setup(t)
	c, code, err := Init(data, repoPath, now)
	must(t, err)
	if !c.Encrypt || c.Confirmed || c.ID.IsZero() {
		t.Fatalf("Einrichtung %+v", c)
	}
	if b, err := os.ReadFile(p(data, KeyFile)); err != nil || len(b) != 32 {
		t.Fatalf("Schlüssel: %v, %d Byte", err, len(b))
	}
	for dir, content := range map[string]string{data: MarkerData, repoPath: MarkerRepo} {
		if !MarkerOK(dir, content) || !isHidden(filepath.Join(dir, MarkerName)) {
			t.Fatalf("Markierung in %s fehlt oder ist nicht versteckt", dir)
		}
	}
	// Vor der erneuten Eingabe des Codes wird nichts gesichert (I11).
	if _, _, _, err := Open(ctx, data); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("vor Bestätigung: %v", err)
	}
	wrong := "0000-0000-0000-0000-0000-0000-0000-0000"
	if _, err := VerifyCode(data, wrong); !errors.Is(err, repo.ErrWrongCode) {
		t.Fatalf("falscher Code: %v", err)
	}
	if ok, err := VerifyCode(data, code); err != nil || !ok {
		t.Fatalf("Code: %v, bestätigt %v", err, ok)
	}
	if ok, err := VerifyCode(data, code); err != nil || ok {
		t.Fatalf("zweite Prüfung: %v, bestätigt %v", err, ok)
	}
	s, c2, rebuilt, err := Open(ctx, data)
	must(t, err)
	if !c2.Confirmed || !s.Repo.Encrypt || rebuilt == nil || rebuilt.Packs != 0 {
		t.Fatalf("nach Bestätigung %+v", c2)
	}
	must(t, s.Index.Close())
	if _, err := os.Stat(p(data, IndexFile)); err != nil {
		t.Fatal("backup.db nicht neben winfleet.db angelegt")
	}
	if _, _, err := Init(data, repoPath+"2", now); err == nil {
		t.Fatal("zweites Repository angenommen")
	}
	_, err = SetEncrypt(data, false)
	must(t, err)
	s, _, rebuilt, err = Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	if s.Repo.Encrypt || rebuilt != nil {
		t.Fatal("Verschlüsselung nicht abgeschaltet")
	}
}

// Ein neues Repository nach einem alten: Dessen Zahlen und der Stand von
// Aufräumen und Prüfung gelten nicht mehr, der Stand der .wfbak schon.
func TestInitForgetsOldRepo(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	s, c, _, err := Open(ctx, data)
	must(t, err)
	must(t, UpdateHealth(ctx, data, s, now))
	must(t, s.Index.Close())
	if h, err := LoadHealth(data); err != nil || h.At.IsZero() {
		t.Fatalf("Zahlen des alten Repositorys: %+v, %v", h, err)
	}
	ts := TaskState{Attempt: now, Success: now}
	must(t, SaveState(data, map[string]TaskState{TaskWfbak: ts, TaskCleanup: ts, TaskSample: ts, TaskStructure: ts}))
	must(t, os.Remove(p(data, ConfigFile)))
	must(t, os.Remove(p(data, KeyFile)))

	// Ein abgelehnter Versuch ändert nichts.
	if _, _, err := Init(data, repoPath, now); err == nil {
		t.Fatal("voller Ordner angenommen")
	}
	if h, err := LoadHealth(data); err != nil || h.At.IsZero() {
		t.Fatalf("nach abgelehntem Versuch: %+v, %v", h, err)
	}

	_, code, err := Init(data, repoPath+"-neu", now)
	must(t, err)
	if h, err := LoadHealth(data); err != nil || !h.At.IsZero() {
		t.Fatalf("Zahlen des alten Repositorys gelten weiter: %+v, %v", h, err)
	}
	st, err := LoadState(data)
	must(t, err)
	if want := map[string]TaskState{TaskWfbak: ts}; !reflect.DeepEqual(st, want) {
		t.Fatalf("Stand der Wartung %+v, erwartet %+v", st, want)
	}
	_, err = VerifyCode(data, code)
	must(t, err)
	s, c2, rebuilt, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	if c2.ID == c.ID || rebuilt == nil {
		t.Fatalf("Index des alten Repositorys übernommen (%s)", c2.ID)
	}
}

func TestInitRejects(t *testing.T) {
	data, repoPath := setup(t)
	if _, _, err := Init(data, filepath.Join(data, "repo"), now); err == nil {
		t.Fatal("Repository im Datenordner angenommen")
	}
	must(t, os.MkdirAll(repoPath, 0o700))
	must(t, os.WriteFile(filepath.Join(repoPath, "x"), []byte("x"), 0o600))
	if _, _, err := Init(data, repoPath, now); err == nil {
		t.Fatal("voller Ordner angenommen")
	}
	if _, err := LoadConfig(data); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nach Fehlschlag: %v", err)
	}
}

func TestStartupCheck(t *testing.T) {
	data, repoPath, _ := initConfirmed(t)
	if probs := StartupCheck(data); len(probs) != 0 {
		t.Fatalf("Befunde: %v", probs)
	}
	// Gelöschte Markierung legt der Start wieder an.
	m := filepath.Join(repoPath, MarkerName)
	must(t, clearAttrs(m))
	must(t, os.Remove(m))
	if probs := StartupCheck(data); len(probs) != 0 || !MarkerOK(repoPath, MarkerRepo) {
		t.Fatalf("Markierung nicht wiederhergestellt: %v", probs)
	}
	// Anderes Repository unter dem Pfad: gemeldet, nicht abgebrochen.
	c, _ := LoadConfig(data)
	c.ID = backup.ID{1}
	must(t, saveConfig(data, c))
	probs := StartupCheck(data)
	if len(probs) != 1 || !errors.Is(probs[0].Err, ErrWrongRepo) {
		t.Fatalf("fremde ID: %v", probs)
	}
	// Platte fehlt.
	c.Path = filepath.Join(filepath.Dir(repoPath), "fehlt")
	must(t, saveConfig(data, c))
	if probs := StartupCheck(data); len(probs) != 1 || !errors.Is(probs[0].Err, ErrWrongRepo) {
		t.Fatalf("fehlende Platte: %v", probs)
	}
	// Ohne Repository nur die Markierung im Datenordner.
	data2, _ := setup(t)
	if probs := StartupCheck(data2); len(probs) != 0 || !MarkerOK(data2, MarkerData) {
		t.Fatalf("ohne Repository: %v", probs)
	}
}

func TestEnsureMarkerRewrite(t *testing.T) {
	dir := t.TempDir()
	must(t, EnsureMarker(dir, "alt\n"))
	must(t, EnsureMarker(dir, "alt\n"))
	must(t, EnsureMarker(dir, MarkerWfbak))
	if !MarkerOK(dir, MarkerWfbak) || MarkerOK(dir, "alt\n") || !isHidden(filepath.Join(dir, MarkerName)) {
		t.Fatal("Markierung nicht ersetzt")
	}
}

func TestSheet(t *testing.T) {
	data, repoPath, code := initConfirmed(t)
	c, _ := LoadConfig(data)
	// Im Test liegt alles auf einem Volume; das echte VolumeID lehnt
	// deshalb jeden Ort ab.
	if err := CheckSheetPath(data, repoPath, filepath.Join(t.TempDir(), "blatt.html")); err == nil || !strings.Contains(err.Error(), "Volume") {
		t.Fatalf("gleiches Volume: %v", err)
	}
	old := volumeOf
	t.Cleanup(func() { volumeOf = old })
	volumeOf = func(path string) (string, error) {
		if inside(repoPath, path) {
			return "repo", nil
		}
		return "anderes", nil
	}
	if err := CheckSheetPath(data, repoPath, filepath.Join(data, "blatt.html")); err == nil {
		t.Fatal("Druckblatt im Datenordner angenommen")
	}
	if err := CheckSheetPath(data, repoPath, filepath.Join(repoPath, "blatt.html")); err == nil {
		t.Fatal("Druckblatt auf dem Volume des Repositorys angenommen")
	}
	sheet := filepath.Join(t.TempDir(), "blatt.html")
	must(t, WriteSheet(data, c, code, sheet, now))
	b, err := os.ReadFile(sheet)
	must(t, err)
	html := string(b)
	for _, g := range strings.Split(code, "-") {
		if !strings.Contains(html, "<span>"+g+"</span>") {
			t.Fatalf("Gruppe %s fehlt im Druckblatt", g)
		}
	}
	if !strings.Contains(html, c.ID.String()) || !strings.Contains(html, "size: A4") || strings.Contains(html, "http") {
		t.Fatal("Druckblatt unvollständig oder nicht offline")
	}
	if err := WriteSheet(data, c, code, sheet, now); err == nil {
		t.Fatal("vorhandenes Druckblatt überschrieben")
	}
}

func TestStatus(t *testing.T) {
	data, _, _ := initConfirmed(t)
	st, err := GetStatus(ctx, data)
	must(t, err)
	if st.Stats == nil || st.StatsError != nil || len(st.Problems) != 0 || st.Total == 0 {
		t.Fatalf("Stand %+v", st)
	}
}

// Nach einem Restore der .wfbak fehlt backup.db; Open baut den Index aus
// dem Repository neu auf.
func TestOpenRebuildsIndex(t *testing.T) {
	data, _, _ := initConfirmed(t)
	s, _, _, err := Open(ctx, data)
	must(t, err)
	raw := []byte("Inhalt einer Datei")
	ss := s.NewSession()
	_, err = ss.Put(ctx, repo.BlobData, backup.Sum(raw), raw)
	must(t, err)
	must(t, ss.Flush(ctx))
	before, err := s.Stats(ctx)
	must(t, err)
	must(t, s.Index.Close())
	must(t, os.Remove(p(data, IndexFile)))

	s, _, rebuilt, err := Open(ctx, data)
	must(t, err)
	defer s.Index.Close()
	if rebuilt == nil || rebuilt.Packs != 1 || rebuilt.Blobs != 1 {
		t.Fatalf("Neuaufbau %+v", rebuilt)
	}
	after, err := s.Stats(ctx)
	must(t, err)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("Stand nach Neuaufbau %+v, vorher %+v", after, before)
	}
	if _, err := os.Stat(p(data, IndexFile) + ".neu"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Zwischendatei liegengeblieben")
	}
}

// TestGuardianKey: init legt das Schlüsselpaar an (I24); ein Repository
// ohne lässt sich nur mit dem Code nachrüsten, und der öffentliche Teil
// kommt nach einem Restore der Einrichtung aus dem Repository zurück.
func TestGuardianKey(t *testing.T) {
	data, repoPath, code := initConfirmed(t)
	c, err := LoadConfig(data)
	must(t, err)
	if len(c.GuardianKey) != 64 {
		t.Fatalf("Schlüssel in repo.json: %q", c.GuardianKey)
	}
	k, err := GuardianKey(data)
	if err != nil || k != c.GuardianKey {
		t.Fatalf("%q %v", k, err)
	}
	// Ältere Einrichtung ohne Feld: Der Schlüssel kommt aus dem Repository.
	c.GuardianKey = ""
	must(t, saveConfig(data, c))
	if k2, err := GuardianKey(data); err != nil || k2 != k {
		t.Fatalf("%q %v", k2, err)
	}
	if c, _ := LoadConfig(data); c.GuardianKey != k {
		t.Fatal("nicht eingetragen")
	}
	if _, err := AddGuardianKey(data, code); err == nil {
		t.Fatal("zweites Schlüsselpaar")
	}

	// Repository von vor I24.
	must(t, os.Remove(filepath.Join(repoPath, "keys", "guardian.json")))
	if _, err := GuardianKey(data); !errors.Is(err, repo.ErrNoGuardianKey) {
		t.Fatalf("ohne Datei: %v", err)
	}
	if _, err := AddGuardianKey(data, strings.Repeat("0", 32)); err == nil {
		t.Fatal("mit falschem Code nachgerüstet")
	}
	k3, err := AddGuardianKey(data, code)
	if err != nil || k3 == k || len(k3) != 64 {
		t.Fatalf("%q %v", k3, err)
	}
	if c, _ := LoadConfig(data); c.GuardianKey != k3 {
		t.Fatal("nachgerüsteter Schlüssel fehlt in repo.json")
	}
}
