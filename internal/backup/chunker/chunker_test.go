package chunker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"
)

// data liefert reproduzierbare Zufallsdaten. ChaCha8 ist in math/rand/v2
// fest spezifiziert und bleibt über Go-Versionen gleich.
func data(n int, seed byte) []byte {
	var s [32]byte
	s[0] = seed
	b := make([]byte, n)
	rand.NewChaCha8(s).Read(b)
	return b
}

func chunks(t *testing.T, r io.Reader) [][]byte {
	t.Helper()
	c := New(r)
	var out [][]byte
	for {
		b, err := c.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, bytes.Clone(b))
	}
}

func TestSizesAndReassembly(t *testing.T) {
	in := data(64<<20, 1)
	cs := chunks(t, bytes.NewReader(in))
	if got := bytes.Join(cs, nil); !bytes.Equal(got, in) {
		t.Fatal("Chunks ergeben nicht wieder die Eingabe")
	}
	for i, c := range cs {
		if len(c) > MaxSize || len(c) < MinSize && i != len(cs)-1 {
			t.Fatalf("Chunk %d hat %d Byte", i, len(c))
		}
	}
	avg := len(in) / len(cs)
	if avg < 400<<10 || avg > 750<<10 {
		t.Fatalf("mittlere Größe %d KiB, erwartet etwa 512–640 KiB", avg>>10)
	}
	t.Logf("%d Chunks, im Mittel %d KiB", len(cs), avg>>10)
}

func TestSmallAndEmpty(t *testing.T) {
	if cs := chunks(t, bytes.NewReader(nil)); len(cs) != 0 {
		t.Fatalf("leere Eingabe ergab %d Chunks", len(cs))
	}
	in := data(MinSize-1, 2)
	if cs := chunks(t, bytes.NewReader(in)); len(cs) != 1 || !bytes.Equal(cs[0], in) {
		t.Fatalf("kleine Eingabe ergab %d Chunks", len(cs))
	}
	// Gleichförmige Daten: kein Schnitt durch den Inhalt, also MaxSize.
	cs := chunks(t, bytes.NewReader(make([]byte, 3*MaxSize+5)))
	if len(cs) != 4 || len(cs[0]) != MaxSize || len(cs[3]) != 5 {
		t.Fatalf("Nullen: %d Chunks", len(cs))
	}
}

// Ein Reader, der byteweise liefert, muss dieselben Grenzen ergeben.
func TestReaderIndependence(t *testing.T) {
	in := data(8<<20, 3)
	a := chunks(t, bytes.NewReader(in))
	b := chunks(t, iotest.HalfReader(iotest.OneByteReader(bytes.NewReader(in))))
	if len(a) != len(b) {
		t.Fatalf("%d gegen %d Chunks", len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Fatalf("Chunk %d verschieden", i)
		}
	}
}

func set(cs [][]byte) map[[32]byte]bool {
	m := map[[32]byte]bool{}
	for _, c := range cs {
		m[sha256.Sum256(c)] = true
	}
	return m
}

// Einfügen und Löschen in der Mitte ändern nur die Chunks an dieser Stelle
// (Probe B1).
func TestInsertAndDelete(t *testing.T) {
	in := data(32<<20, 4)
	base := chunks(t, bytes.NewReader(in))
	known := set(base)
	mid := len(in) / 2
	cases := map[string][]byte{
		"einfügen 1 Byte":  append(append(bytes.Clone(in[:mid]), 'x'), in[mid:]...),
		"einfügen 100 KiB": append(append(bytes.Clone(in[:mid]), data(100<<10, 5)...), in[mid:]...),
		"löschen 1 Byte":   append(bytes.Clone(in[:mid]), in[mid+1:]...),
		"löschen 3 MiB":    append(bytes.Clone(in[:mid]), in[mid+3<<20:]...),
		"anhängen vorn":    append(data(7, 6), in...),
	}
	for name, changed := range cases {
		cs := chunks(t, bytes.NewReader(changed))
		newChunks := 0
		for _, c := range cs {
			if !known[sha256.Sum256(c)] {
				newChunks++
			}
		}
		// Neu sind höchstens die Chunks rund um die Änderung.
		if newChunks > 3 {
			t.Errorf("%s: %d von %d Chunks neu", name, newChunks, len(cs))
		}
		t.Logf("%s: %d von %d Chunks neu", name, newChunks, len(cs))
	}
}

// TestGolden hält Gear-Tabelle und Schnittstellen fest. Schlägt er fehl,
// würde ein neuer Agent anders schneiden als die vorhandenen Stände: keine
// Deduplizierung mehr gegen sie. Nur mit neuer GearVersion ändern.
func TestGolden(t *testing.T) {
	h := sha256.New()
	for _, g := range gear {
		binary.Write(h, binary.BigEndian, g)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != goldenGear {
		t.Errorf("Gear-Tabelle geändert: %s", got)
	}
	h.Reset()
	for _, c := range chunks(t, bytes.NewReader(data(32<<20, 7))) {
		binary.Write(h, binary.BigEndian, uint32(len(c)))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != goldenCuts {
		t.Errorf("Schnittstellen geändert: %s", got)
	}
}

const (
	goldenGear = "b4fefdcb2659b45e8b4393c946a64723d351f84d7e978e796f1209e17ad6086c"
	goldenCuts = "f774ebfd36566aba741f23f38f8c1e1d208e7f714079f4f380925bc3b87badf6"
)

// Ein wiederverwendeter Chunker schneidet wie ein neuer, auch nach einem
// abgebrochenen Datenstrom.
func TestReset(t *testing.T) {
	c := New(bytes.NewReader(data(9<<20, 8)))
	if _, err := c.Next(); err != nil {
		t.Fatal(err)
	}
	for seed := byte(9); seed < 12; seed++ {
		in := data(5<<20+int(seed), seed)
		c.Reset(bytes.NewReader(in))
		for i, want := range chunks(t, bytes.NewReader(in)) {
			if got, err := c.Next(); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("Chunk %d verschieden: %v", i, err)
			}
		}
		if _, err := c.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("Ende: %v", err)
		}
	}
}
