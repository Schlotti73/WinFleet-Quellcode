package backup

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

// Dateiformat:
//
//	Kopf (42 Byte): "WFBAK" 0x00, Formatversion 1, 0x00,
//	                Argon2id: Durchläufe uint32, Speicher in KiB uint32, Threads uint8,
//	                Salz 16 Byte, Nonce-Präfix 7 Byte
//	Blöcke:         je höchstens 64 KiB Klartext, AES-256-GCM mit dem Kopf als
//	                zusätzlichen Daten. Nonce = Präfix || Zähler (uint32) || 1 beim
//	                letzten Block, sonst 0.
//
// Der Zähler macht vertauschte oder doppelte Blöcke erkennbar, die Kennung
// des letzten Blocks eine abgeschnittene Datei.
const (
	magic      = "WFBAK\x00\x01\x00"
	saltLen    = 16
	prefixLen  = 7
	headerLen  = len(magic) + 4 + 4 + 1 + saltLen + prefixLen
	chunkSize  = 64 << 10
	tagSize    = 16
	keyLen     = 32
	argonTime  = 4
	argonMem   = 128 * 1024 // KiB
	argonPar   = 4
	maxMem     = 1 << 20 // KiB; Grenze beim Lesen fremder Köpfe
	maxTime    = 20
	MinPassLen = 12
)

// ErrDecrypt heißt: falsche Passphrase oder veränderte bzw. abgeschnittene
// Datei. Beides lässt sich bei GCM nicht unterscheiden.
var ErrDecrypt = errors.New("Sicherung lässt sich nicht entschlüsseln: Passphrase falsch oder Datei verändert bzw. unvollständig")

type params struct {
	time, mem uint32
	threads   uint8
	salt      []byte
	prefix    []byte
}

func (p params) header() []byte {
	h := make([]byte, 0, headerLen)
	h = append(h, magic...)
	h = binary.BigEndian.AppendUint32(h, p.time)
	h = binary.BigEndian.AppendUint32(h, p.mem)
	h = append(h, p.threads)
	h = append(h, p.salt...)
	return append(h, p.prefix...)
}

func parseHeader(h []byte) (params, error) {
	if len(h) != headerLen || !bytes.Equal(h[:len(magic)], []byte(magic)) {
		return params{}, errors.New("keine WinFleet-Sicherung oder unbekannte Formatversion")
	}
	b := h[len(magic):]
	p := params{time: binary.BigEndian.Uint32(b), mem: binary.BigEndian.Uint32(b[4:]), threads: b[8]}
	p.salt = b[9 : 9+saltLen]
	p.prefix = b[9+saltLen:]
	if p.time == 0 || p.time > maxTime || p.mem < 8*1024 || p.mem > maxMem || p.threads == 0 {
		return params{}, fmt.Errorf("Kopf der Sicherung mit unzulässigen Argon2-Werten (%d, %d KiB, %d)", p.time, p.mem, p.threads)
	}
	return p, nil
}

func (p params) aead(pass []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(pass, p.salt, p.time, p.mem, p.threads, keyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(prefix []byte, n uint32, last bool) []byte {
	b := make([]byte, 0, 12)
	b = append(b, prefix...)
	b = binary.BigEndian.AppendUint32(b, n)
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

// Encrypt schreibt den Kopf nach w und liefert einen Writer für den
// Klartext. Erst Close schreibt den letzten Block; ohne Close ist die Datei
// unbrauchbar.
func Encrypt(w io.Writer, pass []byte) (io.WriteCloser, error) {
	if len(pass) < MinPassLen {
		return nil, fmt.Errorf("Passphrase zu kurz, mindestens %d Zeichen", MinPassLen)
	}
	p := params{time: argonTime, mem: argonMem, threads: argonPar, salt: make([]byte, saltLen), prefix: make([]byte, prefixLen)}
	if _, err := rand.Read(p.salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(p.prefix); err != nil {
		return nil, err
	}
	a, err := p.aead(pass)
	if err != nil {
		return nil, err
	}
	h := p.header()
	if _, err := w.Write(h); err != nil {
		return nil, err
	}
	return &encWriter{w: w, a: a, ad: h, prefix: p.prefix, buf: make([]byte, 0, chunkSize)}, nil
}

type encWriter struct {
	w      io.Writer
	a      cipher.AEAD
	ad     []byte
	prefix []byte
	buf    []byte
	n      uint32
	closed bool
}

func (e *encWriter) Write(b []byte) (int, error) {
	if e.closed {
		return 0, errors.New("Sicherung schon abgeschlossen")
	}
	written := 0
	for len(b) > 0 {
		// Ein voller Block wird erst geschrieben, wenn weitere Daten kommen;
		// sonst wüsste Close nicht, dass er der letzte war.
		if len(e.buf) == chunkSize {
			if err := e.flush(false); err != nil {
				return written, err
			}
		}
		k := min(chunkSize-len(e.buf), len(b))
		e.buf = append(e.buf, b[:k]...)
		b = b[k:]
		written += k
	}
	return written, nil
}

func (e *encWriter) flush(last bool) error {
	if e.n == ^uint32(0) {
		return errors.New("Sicherung zu groß")
	}
	out := e.a.Seal(nil, nonce(e.prefix, e.n, last), e.buf, e.ad)
	e.n++
	e.buf = e.buf[:0]
	_, err := e.w.Write(out)
	return err
}

func (e *encWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	return e.flush(true)
}

// Decrypt liest den Kopf, leitet den Schlüssel ab und liefert einen Reader
// für den Klartext. Jeder Block wird vor der Herausgabe geprüft; ein Fehler
// kommt als ErrDecrypt beim Lesen.
func Decrypt(r io.Reader, pass []byte) (io.Reader, error) {
	h := make([]byte, headerLen)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, errors.New("keine WinFleet-Sicherung (Datei zu kurz)")
	}
	p, err := parseHeader(h)
	if err != nil {
		return nil, err
	}
	a, err := p.aead(pass)
	if err != nil {
		return nil, err
	}
	return &decReader{r: bufio.NewReaderSize(r, chunkSize+tagSize+1), a: a, ad: h, prefix: p.prefix}, nil
}

type decReader struct {
	r      *bufio.Reader
	a      cipher.AEAD
	ad     []byte
	prefix []byte
	n      uint32
	plain  []byte
	done   bool
	err    error
}

func (d *decReader) Read(b []byte) (int, error) {
	for len(d.plain) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		d.err = d.next()
	}
	n := copy(b, d.plain)
	d.plain = d.plain[n:]
	return n, nil
}

func (d *decReader) next() error {
	ct := make([]byte, chunkSize+tagSize)
	n, err := io.ReadFull(d.r, ct)
	switch {
	case errors.Is(err, io.EOF):
		// Kein Block mehr, aber der letzte fehlte: abgeschnitten.
		return ErrDecrypt
	case errors.Is(err, io.ErrUnexpectedEOF):
		ct = ct[:n]
		d.done = true
	case err != nil:
		return err
	default:
		// Ein voller Block ist der letzte, wenn danach nichts mehr kommt.
		if _, err := d.r.Peek(1); errors.Is(err, io.EOF) {
			d.done = true
		} else if err != nil {
			return err
		}
	}
	plain, err := d.a.Open(nil, nonce(d.prefix, d.n, d.done), ct, d.ad)
	if err != nil {
		return ErrDecrypt
	}
	d.n++
	d.plain = plain
	if d.done && len(plain) == 0 {
		return io.EOF
	}
	return nil
}
