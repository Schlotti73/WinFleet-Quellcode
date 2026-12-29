package tray

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	envOut  = "WINFLEET_TRAY_TEST_OUT"
	envDeaf = "WINFLEET_TRAY_TEST_DEAF"
)

// Als Symbol dient das Testprogramm: Mit dem Befehl tray schreibt es auf, was
// es liest, bis die Eingabe endet. So zeigt der Test nichts im Infobereich.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == Command {
		if os.Getenv(envDeaf) != "" {
			time.Sleep(time.Minute)
			os.Exit(3)
		}
		b, _ := io.ReadAll(os.Stdin)
		os.WriteFile(os.Getenv(envOut), append(b, "Ende"...), 0o600)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func waitDone(t *testing.T, p Proc, d time.Duration) {
	t.Helper()
	select {
	case <-p.Done():
	case <-time.After(d):
		p.Kill()
		t.Fatal("läuft noch")
	}
}

// Das Symbol liest, was der Dienst schreibt, und endet mit seiner Eingabe.
func TestProcess(t *testing.T) {
	out := filepath.Join(t.TempDir(), "gelesen")
	t.Setenv(envOut, out)
	p, err := start(0, self(t))
	if err != nil {
		t.Fatal(err)
	}
	p.Send([]byte("eins\n"))
	time.Sleep(200 * time.Millisecond)
	p.Send([]byte("zwei\n"))
	time.Sleep(200 * time.Millisecond)
	p.Close()
	waitDone(t, p, 10*time.Second)
	if b, _ := os.ReadFile(out); string(b) != "eins\nzwei\nEnde" {
		t.Errorf("gelesen: %q", b)
	}
	p.Kill() // danach ohne Wirkung
	p.Close()
}

// Liest das Symbol nicht mehr, hält das den Dienst nie auf.
func TestProcessDeaf(t *testing.T) {
	t.Setenv(envDeaf, "1")
	p, err := start(0, self(t))
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 1<<20) + "\n") // mehr, als die Pipe fasst
	begin := time.Now()
	for range 5 {
		p.Send(line)
		time.Sleep(20 * time.Millisecond)
	}
	if d := time.Since(begin); d > 2*time.Second {
		t.Errorf("Send wartet: %s", d)
	}
	time.Sleep(200 * time.Millisecond)
	if p.Stuck() == 0 {
		t.Error("hängendes Schreiben nicht erkannt")
	}
	p.Kill()
	waitDone(t, p, 5*time.Second)
}

func TestCopy(t *testing.T) {
	t.Setenv(envDeaf, "1")
	root := t.TempDir()
	src, dir := filepath.Join(root, "winfleet-agent.exe"), Dir(filepath.Join(root, "winfleet-agent.exe"))
	if err := copyFile(self(t), src); err != nil {
		t.Fatal(err)
	}
	exe, err := ensureCopy(src, dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := start(0, exe)
	if err != nil {
		t.Fatal(err)
	}
	// Das laufende Symbol hält den Tausch der Dienst-Datei nicht auf.
	fresh := src + ".neu"
	if err := copyFile(src, fresh); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(fresh, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("neue Version")
	f.Close()
	if err := os.Rename(fresh, src); err != nil {
		t.Fatalf("Tausch: %v", err)
	}
	// Auch die Kopie wird neu, obwohl die alte noch läuft.
	if got, err := ensureCopy(src, dir); err != nil || got != exe {
		t.Fatalf("Kopie bei laufendem Symbol: %s, %v", got, err)
	}
	q, err := start(0, exe)
	if err != nil {
		t.Fatal(err)
	}
	if old, _ := filepath.Glob(filepath.Join(dir, "*"+oldSuffix)); len(old) != 1 {
		t.Errorf("alte Kopien: %v", old)
	}
	// Deinstallieren bei laufenden Symbolen, auch dem umbenannten.
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p, 5*time.Second)
	waitDone(t, q, 5*time.Second)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("Ordner noch da: %v", err)
	}
	if err := Remove(dir); err != nil {
		t.Errorf("zweites Mal: %v", err)
	}
}

// Jeder Zustand hat in jeder Größe ein eigenes Bild, das Windows annimmt.
func TestIcons(t *testing.T) {
	for _, n := range []int32{16, 20, 24, 32, 40} {
		seen := map[string]string{}
		for _, s := range []string{StateReady, StateWorking, StateReboot, StateOffline} {
			b := string(iconPNG(s, int(n)))
			if other, ok := seen[b]; ok {
				t.Errorf("%d px: %s sieht aus wie %s", n, s, other)
			}
			seen[b] = s
			h := newIcon(s, n)
			if h == 0 {
				t.Errorf("%d px: Windows nimmt %s nicht an", n, s)
			}
			pDestroyIcon.Call(h)
		}
	}
}
