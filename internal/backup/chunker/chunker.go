// Package chunker zerlegt Daten mit FastCDC in Chunks (S2).
//
// Die Grenzen hängen nur vom Inhalt ab: Wird in einer Datei etwas eingefügt
// oder gelöscht, ändern sich nur die Chunks an dieser Stelle, alle anderen
// bleiben gleich und werden dedupliziert.
//
// Größen und Gear-Tabelle sind fest je Repository (S2). Wer sie ändert,
// verliert die Deduplizierung gegen alle vorhandenen Stände. Der Test
// TestGolden hält deshalb Tabelle und Schnittstellen fest.
package chunker

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Feste Größen nach S2: mindestens 128 KiB, im Mittel etwa 512 KiB,
// höchstens 2 MiB.
const (
	MinSize = 128 << 10
	AvgSize = 512 << 10
	MaxSize = 2 << 20
)

// GearVersion benennt die Gear-Tabelle. Sie steht in der Kennungsdatei des
// Repositorys, damit ein anderer Chunker auffällt.
const GearVersion = "fastcdc-gear-v1"

// Normalisierung Stufe 2 (FastCDC): vor der mittleren Größe ist ein Schnitt
// 4-mal unwahrscheinlicher als 1/AvgSize, danach 4-mal wahrscheinlicher.
// Geprüft werden die oberen Bits, weil in sie bei fp<<1 die letzten 64 Byte
// eingehen.
const (
	maskS = uint64(1<<21-1) << (64 - 21)
	maskL = uint64(1<<17-1) << (64 - 17)
)

var gear [256]uint64

func init() {
	for i := range gear {
		s := sha256.Sum256(fmt.Appendf(nil, "WinFleet %s %d", GearVersion, i))
		gear[i] = binary.BigEndian.Uint64(s[:8])
	}
}

// Cut liefert die Länge des ersten Chunks von data. Bei weniger als
// MinSize Byte ist das alles.
func Cut(data []byte) int {
	n := min(len(data), MaxSize)
	if n <= MinSize {
		return n
	}
	normal := min(n, AvgSize)
	var fp uint64
	i := MinSize
	for ; i < normal; i++ {
		fp = fp<<1 + gear[data[i]]
		if fp&maskS == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		fp = fp<<1 + gear[data[i]]
		if fp&maskL == 0 {
			return i + 1
		}
	}
	return n
}

// Chunker liest einen Datenstrom und liefert ihn Chunk für Chunk.
type Chunker struct {
	r          io.Reader
	buf        []byte
	start, end int
	eof        bool
}

// New liefert einen Chunker über r.
func New(r io.Reader) *Chunker {
	return &Chunker{r: r, buf: make([]byte, 2*MaxSize)}
}

// Reset beginnt einen neuen Datenstrom mit demselben Puffer. Die Grenzen sind
// dieselben wie mit New.
func (c *Chunker) Reset(r io.Reader) { *c = Chunker{r: r, buf: c.buf} }

// Next liefert den nächsten Chunk, am Ende io.EOF. Das Slice gilt nur bis
// zum nächsten Aufruf.
func (c *Chunker) Next() ([]byte, error) {
	if c.end-c.start < MaxSize && !c.eof {
		copy(c.buf, c.buf[c.start:c.end])
		c.end -= c.start
		c.start = 0
		empty := 0
		for c.end < MaxSize && !c.eof {
			n, err := c.r.Read(c.buf[c.end:])
			c.end += n
			switch {
			case errors.Is(err, io.EOF):
				c.eof = true
			case err != nil:
				return nil, err
			case n == 0:
				if empty++; empty > 100 {
					return nil, io.ErrNoProgress
				}
			}
		}
	}
	if c.start == c.end {
		return nil, io.EOF
	}
	n := Cut(c.buf[c.start:c.end])
	chunk := c.buf[c.start : c.start+n]
	c.start += n
	return chunk, nil
}
