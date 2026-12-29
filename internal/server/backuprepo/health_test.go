package backuprepo

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/notify"
)

// problemKeys ordnet Probleme nach Schlüssel; den Platz auf dem Laufwerk
// des Tests lässt es weg, er hängt vom Rechner ab.
func problemKeys(ps []notify.Problem) map[string]notify.Problem {
	out := map[string]notify.Problem{}
	for _, p := range ps {
		if !strings.HasPrefix(p.Key, "repo.space.") {
			out[p.Key] = p
		}
	}
	return out
}

func noName(id string) string { return id }

func TestProblems(t *testing.T) {
	data, repoPath := setup(t)
	if ps := Problems(data, now, noName); len(ps) != 0 {
		t.Fatalf("ohne alles: %+v", ps)
	}

	// .wfbak: überfällig erst 2 Tage nach dem letzten Erfolg, ohne Erfolg
	// 2 Tage nach dem ersten Fehlschlag.
	must(t, SaveSchedule(data, Schedule{At: "03:00", Keep: 3, WfbakDir: `E:\wfbak`}))
	st := map[string]TaskState{}
	ts := st[TaskWfbak]
	ts.Record(now, "", os.ErrNotExist)
	st[TaskWfbak] = ts
	must(t, SaveState(data, st))
	if ps := problemKeys(Problems(data, now.Add(47*time.Hour), noName)); len(ps) != 0 {
		t.Fatalf("zu früh: %+v", ps)
	}
	if ps := problemKeys(Problems(data, now.Add(48*time.Hour), noName)); len(ps) != 1 || ps["wfbak"].Text == "" {
		t.Fatalf(".wfbak: %+v", ps)
	}
	ts.Record(now.Add(49*time.Hour), "ok", nil)
	if !ts.Failing.IsZero() {
		t.Fatal("Failing nach Erfolg")
	}
	st[TaskWfbak] = ts
	must(t, SaveState(data, st))
	if ps := problemKeys(Problems(data, now.Add(50*time.Hour), noName)); len(ps) != 0 {
		t.Fatalf("nach Erfolg: %+v", ps)
	}

	// Einrichtung offen: still.
	_, code, err := Init(data, repoPath, now)
	must(t, err)
	if ps := problemKeys(Problems(data, now.Add(50*time.Hour), noName)); len(ps) != 0 {
		t.Fatalf("offen: %+v", ps)
	}
	_, err = VerifyCode(data, code)
	must(t, err)

	// Prüfung schlägt seit einem Tag fehl, Kopie älter als 7 Tage.
	later := now.Add(50 * time.Hour)
	for _, task := range []string{TaskSample, TaskCleanup} {
		ts := TaskState{}
		ts.Record(later.Add(-25*time.Hour), "", os.ErrPermission)
		ts.Record(later.Add(-time.Hour), "", os.ErrPermission)
		st[task] = ts
	}
	must(t, SaveState(data, st))
	c, err := LoadConfig(data)
	must(t, err)
	c.Copies = []CopyInfo{{Path: `E:\Kopie`, Volume: "e", Last: later.Add(-8 * 24 * time.Hour)}}
	must(t, saveConfig(data, c))
	ps := problemKeys(Problems(data, later, noName))
	for _, key := range []string{"task.sample", "task.cleanup", `copy:E:\Kopie`} {
		if _, ok := ps[key]; !ok {
			t.Errorf("%s fehlt: %+v", key, ps)
		}
	}
	for _, p := range ps {
		if strings.Contains(p.Text, `E:\`) || strings.Contains(p.Text, repoPath) {
			t.Errorf("Pfad im Text: %q", p.Text)
		}
	}

	// Repository weg: nur das eine Problem, keine Folgefehler der Aufgaben.
	must(t, os.Rename(repoPath, repoPath+"-weg"))
	ps = problemKeys(Problems(data, later, noName))
	if len(ps) != 1 || ps["repo.missing"].Text == "" {
		t.Fatalf("Repository weg: %+v", ps)
	}
}
