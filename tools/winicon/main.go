// Command winicon erzeugt die Programm-Icons der WinFleet-Programme als
// Windows-Ressource (.syso): winfleet-server.exe aus dem Favicon des
// Webinterfaces, winfleet-agent.exe, winfleet-release.exe und
// winfleet-restore.exe aus ihren Quellen in .docs/logo. Go bindet die Datei beim Bau für windows/amd64 von
// selbst ein; für Linux wird sie ignoriert.
//
// Aufruf im Repository-Ordner, erzeugt alle vier:
//
//	go run ./tools/winicon
//
// Die SVG-Datei bleibt jeweils die einzige Quelle. Der Generator versteht
// nur deren einfache Form (abgerundetes Quadrat, Winkel als Linienzüge) und
// bricht bei allem anderen ab, statt still etwas wegzulassen. Ändert sich
// eine Quelle, erneut ausführen; ein Test vergleicht die eingecheckten
// Dateien mit dem Ergebnis.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultSVG  = "internal/server/web/static/favicon.svg"
	defaultSyso = "cmd/winfleet-server/rsrc_windows_amd64.syso"
)

// targets: je Programm die Quelle und die Ressource, die Go einbindet.
// Das Icon des Agents erscheint erst mit dem nächsten signierten Release,
// weil es die Agent-Datei ändert.
var targets = []struct{ svg, syso string }{
	{defaultSVG, defaultSyso},
	{".docs/logo/winfleet-agent-icon.svg", "cmd/winfleet-agent/rsrc_windows_amd64.syso"},
	{".docs/logo/winfleet-release-icon.svg", "tools/release/rsrc_windows_amd64.syso"},
	{".docs/logo/winfleet-restore-icon.svg", "cmd/winfleet-restore/rsrc_windows_amd64.syso"},
}

// Größen im Icon; Explorer und Taskleiste wählen die passende.
var sizes = []int{16, 20, 24, 32, 40, 48, 64, 256}

func main() {
	svgPath := flag.String("svg", "", "nur diese Quelle (mit -o); ohne beide: alle Programme")
	out := flag.String("o", "", "Ziel zu -svg: Windows-Ressource für amd64")
	ico := flag.String("ico", "", "zu -svg zusätzlich als .ico schreiben (optional)")
	flag.Parse()
	var err error
	switch {
	case *svgPath == "" && *out == "" && *ico == "":
		err = runAll()
	case *svgPath != "" && *out != "":
		err = run(*svgPath, *out, *ico)
	default:
		err = errors.New("-svg und -o gehören zusammen")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "winicon:", err)
		os.Exit(1)
	}
}

func runAll() error {
	for _, t := range targets {
		if err := run(t.svg, t.syso, ""); err != nil {
			return fmt.Errorf("%s: %w", t.svg, err)
		}
	}
	return nil
}

func run(svgPath, out, ico string) error {
	src, err := os.ReadFile(svgPath)
	if err != nil {
		return err
	}
	pngs, err := renderAll(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, syso(pngs), 0o644); err != nil {
		return err
	}
	fmt.Println("geschrieben:", out)
	if ico != "" {
		if err := os.WriteFile(ico, icoFile(pngs), 0o644); err != nil {
			return err
		}
		fmt.Println("geschrieben:", ico)
	}
	return nil
}

// renderAll liest das Favicon und liefert ein PNG je Größe aus sizes.
func renderAll(src []byte) ([][]byte, error) {
	l, err := parse(string(src))
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, n := range sizes {
		var b bytes.Buffer
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&b, l.render(n)); err != nil {
			return nil, err
		}
		out = append(out, b.Bytes())
	}
	return out, nil
}

type pt struct{ x, y float64 }

type mark struct {
	poly []pt
	col  color.NRGBA
}

type logo struct {
	size, rx float64
	bg       color.NRGBA
	marks    []mark
}

var (
	reView  = regexp.MustCompile(`<svg [^>]*viewBox="0 0 (\d+) (\d+)"`)
	reRect  = regexp.MustCompile(`<rect width="(\d+)" height="(\d+)" rx="(\d+)" fill="(#[0-9A-Fa-f]{6})"/>`)
	reGroup = regexp.MustCompile(`<g fill="none" stroke-width="(\d+(?:\.\d+)?)" stroke-linecap="butt" stroke-linejoin="miter">`)
	rePath  = regexp.MustCompile(`<path d="M(\d+) (\d+) L(\d+) (\d+) L(\d+) (\d+)" stroke="(#[0-9A-Fa-f]{6})"/>`)
	reTag   = regexp.MustCompile(`<([a-zA-Z]+)`)
)

// parse versteht genau die Form des Favicons. Jedes andere Element führt
// zum Abbruch, damit das Icon nie stillschweigend vom Favicon abweicht.
func parse(s string) (logo, error) {
	var l logo
	for _, m := range reTag.FindAllStringSubmatch(s, -1) {
		switch m[1] {
		case "svg", "rect", "g", "path":
		default:
			return l, fmt.Errorf("Element <%s> wird nicht unterstützt", m[1])
		}
	}
	v := reView.FindStringSubmatch(s)
	if v == nil || v[1] != v[2] {
		return l, errors.New("quadratische viewBox fehlt")
	}
	l.size = num(v[1])
	r := reRect.FindAllStringSubmatch(s, -1)
	if len(r) != 1 || strings.Count(s, "<rect") != 1 || num(r[0][1]) != l.size || num(r[0][2]) != l.size {
		return l, errors.New("genau ein Hintergrund-Rechteck über die ganze Fläche erwartet")
	}
	l.rx, l.bg = num(r[0][3]), hex(r[0][4])
	g := reGroup.FindAllStringSubmatch(s, -1)
	if len(g) != 1 || strings.Count(s, "<g") != 1 {
		return l, errors.New("genau eine Gruppe mit Strichbreite erwartet")
	}
	half := num(g[0][1]) / 2
	paths := rePath.FindAllStringSubmatch(s, -1)
	if len(paths) == 0 || len(paths) != strings.Count(s, "<path") {
		return l, errors.New("unbekannte Pfadform")
	}
	for _, p := range paths {
		a, b, c := pt{num(p[1]), num(p[2])}, pt{num(p[3]), num(p[4])}, pt{num(p[5]), num(p[6])}
		poly, err := chevron(a, b, c, half)
		if err != nil {
			return l, err
		}
		l.marks = append(l.marks, mark{poly, hex(p[7])})
	}
	return l, nil
}

func num(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64) // durch die Muster immer gültig
	return f
}

func hex(s string) color.NRGBA {
	v, _ := strconv.ParseUint(s[1:], 16, 32)
	return color.NRGBA{uint8(v >> 16), uint8(v >> 8), uint8(v), 0xFF}
}

// chevron liefert die Umrisslinie des Linienzugs a-b-c mit halber
// Strichbreite h, stumpfen Enden und spitzer Ecke (wie SVG butt/miter).
func chevron(a, b, c pt, h float64) ([]pt, error) {
	n1, d1 := normal(a, b)
	n2, d2 := normal(b, c)
	off := func(p, n pt, s float64) pt { return pt{p.x + s*n.x, p.y + s*n.y} }
	outer, ok1 := intersect(off(a, n1, h), d1, off(b, n2, h), d2)
	inner, ok2 := intersect(off(a, n1, -h), d1, off(b, n2, -h), d2)
	if !ok1 || !ok2 {
		return nil, errors.New("Linienzug ohne Knick")
	}
	// SVG kappt Spitzen ab stroke-miterlimit 4.
	if dist(outer, inner)/(2*h) > 4 {
		return nil, errors.New("Spitze über dem Miter-Limit")
	}
	return []pt{off(a, n1, h), outer, off(c, n2, h), off(c, n2, -h), inner, off(a, n1, -h)}, nil
}

func normal(p, q pt) (n, d pt) {
	l := dist(p, q)
	d = pt{(q.x - p.x) / l, (q.y - p.y) / l}
	return pt{-d.y, d.x}, d
}

func intersect(p1, d1, p2, d2 pt) (pt, bool) {
	den := d1.x*d2.y - d1.y*d2.x
	if math.Abs(den) < 1e-9 {
		return pt{}, false
	}
	t := ((p2.x-p1.x)*d2.y - (p2.y-p1.y)*d2.x) / den
	return pt{p1.x + t*d1.x, p1.y + t*d1.y}, true
}

func dist(p, q pt) float64 { return math.Hypot(q.x-p.x, q.y-p.y) }

func inPoly(p pt, poly []pt) bool {
	in := false
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		a, b := poly[i], poly[j]
		if (a.y > p.y) != (b.y > p.y) && p.x < (b.x-a.x)*(p.y-a.y)/(b.y-a.y)+a.x {
			in = !in
		}
	}
	return in
}

func (l logo) inRect(p pt) bool {
	if p.x < 0 || p.y < 0 || p.x > l.size || p.y > l.size {
		return false
	}
	cx := math.Max(l.rx, math.Min(p.x, l.size-l.rx))
	cy := math.Max(l.rx, math.Min(p.y, l.size-l.rx))
	return dist(p, pt{cx, cy}) <= l.rx
}

// render zeichnet das Logo in n×n Pixeln mit 16×16 Abtastpunkten je Pixel
// als Kantenglättung; außerhalb des Rechtecks bleibt es durchsichtig.
func (l logo) render(n int) *image.NRGBA {
	const ss = 16
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	scale := l.size / float64(n)
	for py := 0; py < n; py++ {
		for px := 0; px < n; px++ {
			var r, g, b, hit float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					p := pt{(float64(px) + (float64(sx)+0.5)/ss) * scale, (float64(py) + (float64(sy)+0.5)/ss) * scale}
					if !l.inRect(p) {
						continue
					}
					c := l.bg
					for _, m := range l.marks {
						if inPoly(p, m.poly) {
							c = m.col
						}
					}
					r, g, b, hit = r+float64(c.R), g+float64(c.G), b+float64(c.B), hit+1
				}
			}
			if hit == 0 {
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: uint8(math.Round(r / hit)), G: uint8(math.Round(g / hit)), B: uint8(math.Round(b / hit)),
				A: uint8(math.Round(255 * hit / (ss * ss))),
			})
		}
	}
	return img
}

// icoFile baut eine .ico-Datei mit PNG-Einträgen.
func icoFile(pngs [][]byte) []byte {
	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	le([3]uint16{0, 1, uint16(len(pngs))})
	off := 6 + 16*len(pngs)
	for i, p := range pngs {
		le([4]uint8{dim(sizes[i]), dim(sizes[i]), 0, 0})
		le([2]uint16{1, 32})
		le([2]uint32{uint32(len(p)), uint32(off)})
		off += len(p)
	}
	for _, p := range pngs {
		b.Write(p)
	}
	return b.Bytes()
}

// dim: 256 steht in Icon-Verzeichnissen als 0.
func dim(n int) uint8 {
	if n >= 256 {
		return 0
	}
	return uint8(n)
}

const (
	rtIcon      = 3
	rtGroupIcon = 14
	langEnUS    = 0x0409
	groupID     = 1

	machineAMD64     = 0x8664
	relAMD64Addr32NB = 3 // Feld enthält Offset im Abschnitt, der Linker addiert dessen RVA
	scnInitData      = 0x00000040
	scnMemRead       = 0x40000000
	symClassStatic   = 3
)

// syso baut eine COFF-Objektdatei mit einem Abschnitt .rsrc: RT_ICON je
// Größe und eine RT_GROUP_ICON, die sie zusammenfasst. Aufbau wie in
// Ressourcendateien üblich: Verzeichnis Typ → ID → Sprache → Datenbeschreibung.
// Die Datenbeschreibungen enthalten RVAs; dafür trägt jede eine Relocation
// auf das Abschnittssymbol.
func syso(pngs [][]byte) []byte {
	group := groupIcon(pngs)

	// Platz der Verzeichnisse: Wurzel mit 2 Typen, Typ RT_ICON mit n IDs,
	// Typ RT_GROUP_ICON mit 1 ID, dann n+1 Sprachverzeichnisse mit je
	// einem Eintrag, dann n+1 Datenbeschreibungen.
	n := len(pngs)
	dirSize := func(entries int) int { return 16 + 8*entries }
	root := 0
	iconDir := root + dirSize(2)
	groupDir := iconDir + dirSize(n)
	langDirs := groupDir + dirSize(1)
	entries := langDirs + (n+1)*dirSize(1)
	data := entries + (n+1)*16

	blobs := append(append([][]byte{}, pngs...), group) // Datenbeschreibung i gehört zu blobs[i]
	offsets := make([]int, len(blobs))
	end := data
	for i, b := range blobs {
		end = align(end, 8)
		offsets[i] = end
		end += len(b)
	}
	end = align(end, 8)

	sec := make([]byte, end)
	put32 := func(at int, v uint32) { binary.LittleEndian.PutUint32(sec[at:], v) }
	put16 := func(at int, v uint16) { binary.LittleEndian.PutUint16(sec[at:], v) }
	dir := func(at, ids int) { put16(at+14, uint16(ids)) } // nur ID-Einträge
	entry := func(at int, id uint32, target int, subdir bool) {
		put32(at, id)
		v := uint32(target)
		if subdir {
			v |= 0x80000000
		}
		put32(at+4, v)
	}

	dir(root, 2) // nach ID aufsteigend
	entry(root+16, rtIcon, iconDir, true)
	entry(root+24, rtGroupIcon, groupDir, true)
	dir(iconDir, n)
	for i := 0; i < n; i++ {
		entry(iconDir+16+8*i, uint32(i+1), langDirs+i*dirSize(1), true)
	}
	dir(groupDir, 1)
	entry(groupDir+16, groupID, langDirs+n*dirSize(1), true)
	var relocs []uint32
	for i := range blobs {
		ld := langDirs + i*dirSize(1)
		dir(ld, 1)
		e := entries + 16*i
		entry(ld+16, langEnUS, e, false)
		put32(e, uint32(offsets[i]))
		put32(e+4, uint32(len(blobs[i])))
		relocs = append(relocs, uint32(e))
		copy(sec[offsets[i]:], blobs[i])
	}

	const headers = 20 + 40
	relocAt := headers + len(sec)
	symAt := relocAt + 10*len(relocs)

	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	// COFF-Kopf
	le(uint16(machineAMD64))
	le(uint16(1)) // Abschnitte
	le(uint32(0)) // Zeitstempel: 0, damit die Datei reproduzierbar ist
	le(uint32(symAt))
	le(uint32(1)) // Symbole
	le(uint16(0)) // kein optionaler Kopf
	le(uint16(0))
	// Abschnittskopf
	b.WriteString(".rsrc\x00\x00\x00")
	le([2]uint32{0, 0}) // VirtualSize, VirtualAddress
	le(uint32(len(sec)))
	le(uint32(headers))
	le(uint32(relocAt))
	le(uint32(0))
	le(uint16(len(relocs)))
	le(uint16(0))
	le(uint32(scnInitData | scnMemRead))
	b.Write(sec)
	for _, r := range relocs {
		le(r)
		le(uint32(0)) // Symbol 0: der Abschnitt
		le(uint16(relAMD64Addr32NB))
	}
	// Symbol .rsrc, Abschnitt 1, statisch
	b.WriteString(".rsrc\x00\x00\x00")
	le(uint32(0))
	le(int16(1))
	le(uint16(0))
	le(uint8(symClassStatic))
	le(uint8(0))
	le(uint32(4)) // leere Stringtabelle
	return b.Bytes()
}

// groupIcon ist das Verzeichnis der Icons (GRPICONDIR) mit Verweis auf die
// RT_ICON-IDs 1..n.
func groupIcon(pngs [][]byte) []byte {
	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	le([3]uint16{0, 1, uint16(len(pngs))})
	for i, p := range pngs {
		le([4]uint8{dim(sizes[i]), dim(sizes[i]), 0, 0})
		le([2]uint16{1, 32})
		le(uint32(len(p)))
		le(uint16(i + 1))
	}
	return b.Bytes()
}

func align(n, a int) int { return (n + a - 1) / a * a }
