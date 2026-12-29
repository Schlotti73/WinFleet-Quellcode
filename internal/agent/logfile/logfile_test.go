package logfile

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func size(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

func TestStaysUnderLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	const limit = 10 << 10
	w, err := Open(p, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	line := []byte(strings.Repeat("x", 99) + "\n")
	for i := range 2000 {
		if _, err := w.Write(line); err != nil {
			t.Fatal(i, err)
		}
		if total := size(p) + size(w.Old()); total > limit {
			t.Fatalf("nach %d Zeilen %d Byte, Grenze %d", i, total, limit)
		}
	}
	if size(w.Old()) == 0 {
		t.Fatal("keine Rotation")
	}
}

func TestNewestKept(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 2048)
	for i := range 100 {
		w.Write([]byte(strings.Repeat("a", 50) + "\n"))
		_ = i
	}
	w.Write([]byte("LETZTE\n"))
	w.Close()
	b, _ := os.ReadFile(p)
	if !bytes.HasSuffix(b, []byte("LETZTE\n")) {
		t.Fatal("neuester Eintrag fehlt")
	}
}

func TestHugeEntryTruncated(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 4096)
	defer w.Close()
	n, err := w.Write(bytes.Repeat([]byte("y"), 10000))
	if err != nil || n != 10000 {
		t.Fatalf("%d %v", n, err)
	}
	if total := size(p) + size(w.Old()); total > 4096 {
		t.Fatalf("%d Byte über der Grenze", total)
	}
}

func TestReopenAppends(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 1<<20)
	w.Write([]byte("eins\n"))
	w.Close()
	w, _ = Open(p, 1<<20)
	w.Write([]byte("zwei\n"))
	w.Close()
	b, _ := os.ReadFile(p)
	if string(b) != "eins\nzwei\n" {
		t.Fatalf("%q", b)
	}
}
