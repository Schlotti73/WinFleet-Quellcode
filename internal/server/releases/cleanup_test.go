package releases

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

var cleanNow = time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)

type rel struct {
	v, min, rt         string
	approved, unproven bool
	days               int // Alter in Tagen
}

func TestObsolete(t *testing.T) {
	// Neueste zuerst; 1.4 ist freigegeben, 1.5 und 1.6 noch nicht.
	base := []rel{
		{v: "1.6.0", min: "1.3.0", rt: "3.0.0", days: 30},
		{v: "1.5.0", min: "1.3.0", rt: "3.0.0", days: 40},
		{v: "1.4.0", min: "1.3.0", rt: "3.0.0", days: 50, approved: true},
		{v: "1.3.0", min: "1.1.0", rt: "2.0.0", days: 60},
		{v: "1.2.0", min: "1.1.0", rt: "2.0.0", days: 70, approved: true},
		{v: "1.1.0", min: "1.0.0", rt: "1.0.0", days: 80, approved: true},
		{v: "1.0.0", min: "1.0.0", rt: "1.0.0", days: 90},
	}
	for _, c := range []struct {
		name          string
		change        func([]rel) []rel
		pcs, open     []string
		agents, rtime string
	}{
		{name: "neueste 3 und 2 freigegebene", pcs: []string{"1.6.0", "1.4.0"}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "laufende Version braucht der Server nicht", pcs: []string{"1.3.0"}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "Zwischenschritt", pcs: []string{"1.2.0"}, agents: "1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "zwei Zwischenschritte", pcs: []string{"1.0.0"}, agents: "1.0.0"},
		{name: "unbekannte und neuere Version", pcs: []string{"", "dev", "9.0.0"}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "offener Auftrag", open: []string{"1.1.0"}, agents: "1.3.0 1.0.0"},
		{name: "bewusst importierte ältere", change: func(l []rel) []rel { l[6].days = 6; return l }, agents: "1.3.0 1.1.0"},
		{name: "bewusst importierte ältere, Frist vorbei", change: func(l []rel) []rel { l[6].days = 8; return l }, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "alle in einer Woche", change: func(l []rel) []rel {
			for i := range l {
				l[i].days = i
			}
			return l
		}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "alle in einem Paket", change: func(l []rel) []rel {
			for i := range l {
				l[i].days = 1
			}
			return l
		}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "ohne Prüfung bleibt und zählt nicht mit", change: func(l []rel) []rel {
			return append([]rel{{v: "9.9.9", min: "1.0.0", rt: "3.0.0", days: 30, unproven: true}}, l...)
		}, agents: "1.3.0 1.1.0 1.0.0", rtime: "1.0.0"},
		{name: "wenige Versionen", change: func(l []rel) []rel { return l[:3] }, rtime: "2.0.0 1.0.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			list := slices.Clone(base)
			if c.change != nil {
				list = c.change(list)
			}
			var agents []store.AgentRelease
			for _, r := range list {
				a := store.AgentRelease{Agent: release.Agent{Version: r.v, MinVersion: r.min}, Verified: !r.unproven,
					ImportedAt: cleanNow.AddDate(0, 0, -r.days)}
				a.Runtime.Version = r.rt
				if r.approved {
					a.ApprovedAt = a.ImportedAt
				}
				agents = append(agents, a)
			}
			var rts []store.RuntimeRelease
			for _, v := range []string{"3.0.0", "2.0.0", "1.0.0"} {
				rts = append(rts, store.RuntimeRelease{Runtime: release.Runtime{Version: v}, ImportedAt: cleanNow.AddDate(0, 0, -100)})
			}
			da, dr := Obsolete(agents, rts, c.pcs, c.open, cleanNow)
			if got := strings.Join(da, " "); got != c.agents {
				t.Errorf("Agents: %q, erwartet %q", got, c.agents)
			}
			if got := strings.Join(dr, " "); got != c.rtime {
				t.Errorf("Laufzeitpakete: %q, erwartet %q", got, c.rtime)
			}
		})
	}
	if a, r := Obsolete(nil, nil, []string{"1.0.0"}, nil, cleanNow); a != nil || r != nil {
		t.Errorf("leere Ablage: %v %v", a, r)
	}
}

func TestCleanup(t *testing.T) {
	ctx := context.Background()
	admin := store.Actor{User: "dienst"}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := &Repo{Dir: filepath.Join(t.TempDir(), "releases"), Key: pub}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "winfleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := cleanNow.AddDate(0, 0, -60)
	age := func(at time.Time, parts ...string) string {
		t.Helper()
		p := filepath.Join(append([]string{repo.Dir}, parts...)...)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exists := func(parts ...string) bool {
		_, err := os.Stat(filepath.Join(append([]string{repo.Dir}, parts...)...))
		return err == nil
	}
	add := func(v, rt string) {
		t.Helper()
		imp, err := repo.Import(makeDir(t, priv, v, rt), false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddRuntimeRelease(ctx, admin, imp.Runtimes[0], old); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddAgentRelease(ctx, admin, imp.Agents[0], true, old); err != nil {
			t.Fatal(err)
		}
		// Das Setup steht nicht in der Datenbank.
		d := filepath.Join(repo.Dir, release.KindSetup, v)
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, release.SetupFile(v)), []byte("msi"), 0o600)
		age(old, release.KindAgent, v)
		age(old, release.KindSetup, v)
		age(old, release.KindRuntime, rt)
	}
	add("0.7.1", "1.0.0")
	add("0.7.2", "1.0.1")
	add("0.7.3", "1.0.2")
	add("0.7.4", "1.0.3")
	add("0.7.5", "1.0.4")
	add("0.7.6", "1.0.5")
	// Reste: alt und ohne Eintrag, frisch ohne Eintrag (Import läuft), fremd.
	for _, n := range []string{"0.1.0", "0.1.1", "0.1.2.neu", "Notizen", ".weg-0.0.9"} {
		os.MkdirAll(filepath.Join(repo.Dir, release.KindAgent, n), 0o700)
		age(old, release.KindAgent, n)
	}
	age(cleanNow, release.KindAgent, "0.1.1")

	// 0.7.2 ist Ziel eines offenen Auftrags.
	tok, _, err := st.CreateEnrollmentToken(ctx, admin, "", store.DefaultTokenTTL, cleanNow)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := st.Enroll(ctx, tok, protocol.EnrollRequest{Hostname: "PC-01", Version: "0.7.1",
		OS: protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}}, "",
		func(string) (*x509.Certificate, error) {
			return &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: cleanNow, NotAfter: cleanNow.AddDate(1, 0, 0)}, nil
		}, cleanNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := protocol.NewCommand(protocol.NewID(), protocol.CmdAgentUpdate, protocol.AgentUpdateParams{Version: "0.7.2"}, cleanNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueJob(ctx, admin, id, c, cleanNow); err != nil {
		t.Fatal(err)
	}

	// Probelauf: nennt dasselbe, löscht nichts.
	dry, err := repo.Cleanup(ctx, st, admin, cleanNow, true)
	if err != nil || strings.Join(dry.Agents, " ") != "0.7.3 0.7.1" || strings.Join(dry.Runtimes, " ") != "1.0.2 1.0.0" || dry.Freed == 0 {
		t.Fatalf("Probelauf: %+v %v", dry, err)
	}
	if list, _ := st.AgentReleases(ctx); len(list) != 6 || !exists(release.KindAgent, "0.7.1") || !exists(release.KindAgent, ".weg-0.0.9") {
		t.Fatal("Probelauf hat gelöscht")
	}

	// Unter Windows hält ein laufender Download sein Setup fest.
	held, err := repo.File(release.KindSetup, "0.7.3")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := repo.Cleanup(ctx, st, admin, cleanNow, false)
	if runtime.GOOS == "windows" {
		if err == nil || !exists(release.KindSetup, "0.7.3", release.SetupFile("0.7.3")) {
			t.Errorf("offenes Setup gelöscht: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	held.Close()
	if !slices.Equal(rep.Agents, dry.Agents) || !slices.Equal(rep.Runtimes, dry.Runtimes) {
		t.Errorf("anders als der Probelauf: %+v", rep)
	}
	slices.Sort(rep.Leftovers)
	if got := strings.Join(rep.Leftovers, " "); got != "agent/.weg-0.0.9 agent/0.1.0 agent/0.1.2.neu" {
		t.Errorf("Reste: %s", got)
	}
	// Der nächste Durchgang holt das Setup nach, danach ist Ruhe.
	if _, err := repo.Cleanup(ctx, st, admin, cleanNow, false); err != nil {
		t.Fatal(err)
	}
	if rep, err := repo.Cleanup(ctx, st, admin, cleanNow, false); err != nil || !rep.Empty() {
		t.Errorf("noch einmal: %+v %v", rep, err)
	}
	for _, v := range []string{"0.7.1", "0.7.3"} {
		if exists(release.KindAgent, v) || exists(release.KindSetup, v) {
			t.Errorf("%s liegt noch da", v)
		}
	}
	for _, v := range []string{"0.7.2", "0.7.4", "0.7.5", "0.7.6"} {
		if _, err := repo.Envelope(release.KindAgent, v); err != nil || !exists(release.KindSetup, v) {
			t.Errorf("%s fehlt: %v", v, err)
		}
	}
	if exists(release.KindRuntime, "1.0.0") || !exists(release.KindRuntime, "1.0.1") {
		t.Error("falsches Laufzeitpaket gelöscht")
	}
	if !exists(release.KindAgent, "0.1.1") || !exists(release.KindAgent, "Notizen") {
		t.Error("frischer Import oder fremder Ordner gelöscht")
	}
	entries, err := st.Audit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, e := range entries {
		if e.Action == "release.delete" {
			targets = append(targets, e.Target)
		}
	}
	slices.Sort(targets)
	if got := strings.Join(targets, ", "); got != "agent 0.7.1, agent 0.7.3, runtime 1.0.0, runtime 1.0.2" {
		t.Errorf("Audit-Log: %s", got)
	}

	// Eine gelöschte Version lässt sich wieder importieren.
	if imp, err := repo.Import(makeDir(t, priv, "0.7.1", "1.0.0"), false); err != nil || len(imp.Agents) != 1 {
		t.Errorf("erneuter Import: %+v %v", imp, err)
	} else if added, err := st.AddAgentRelease(ctx, admin, imp.Agents[0], true, cleanNow); err != nil || !added {
		t.Errorf("erneuter Eintrag: %v %v", added, err)
	}
	// Ein noch genanntes Laufzeitpaket geht nie, und dann bleibt alles.
	if err := st.DeleteReleases(ctx, admin, []string{"0.7.2"}, []string{"1.0.5"}, cleanNow); err == nil {
		t.Error("genutztes Laufzeitpaket gelöscht")
	}
	if _, err := st.GetAgentRelease(ctx, "0.7.2"); errors.Is(err, store.ErrNotFound) {
		t.Error("halb gelöscht")
	}
}
