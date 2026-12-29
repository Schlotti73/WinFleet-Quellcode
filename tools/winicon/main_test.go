package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var root = filepath.Join("..", "..")

// Jede eingecheckte Ressource muss genau ihrer Quelle entsprechen; beim
// Server ist das das Favicon, sonst zeigte die .exe ein anderes Logo als
// das Webinterface.
func TestSysoMatchesSource(t *testing.T) {
	for _, tg := range targets {
		src, err := os.ReadFile(filepath.Join(root, tg.svg))
		if err != nil {
			t.Fatal(err)
		}
		pngs, err := renderAll(src)
		if err != nil {
			t.Fatalf("%s: %v", tg.svg, err)
		}
		want := syso(pngs)
		got, err := os.ReadFile(filepath.Join(root, tg.syso))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s ist veraltet: go run ./tools/winicon", tg.syso)
		}
		again, _ := renderAll(src)
		if !bytes.Equal(syso(again), want) {
			t.Errorf("%s: Ergebnis nicht reproduzierbar", tg.svg)
		}
	}
}

// Die Programme sollen sich in der Taskleiste unterscheiden.
func TestIconsDiffer(t *testing.T) {
	seen := map[string]string{}
	for _, tg := range targets {
		src, err := os.ReadFile(filepath.Join(root, tg.svg))
		if err != nil {
			t.Fatal(err)
		}
		pngs, err := renderAll(src)
		if err != nil {
			t.Fatal(err)
		}
		if prev, ok := seen[string(pngs[0])]; ok {
			t.Errorf("%s sieht bei 16 px aus wie %s", tg.svg, prev)
		}
		seen[string(pngs[0])] = tg.svg
	}
}

func TestSysoStructure(t *testing.T) {
	src, _ := os.ReadFile(filepath.Join(root, defaultSVG))
	pngs, err := renderAll(src)
	if err != nil {
		t.Fatal(err)
	}
	obj := syso(pngs)
	f, err := pe.NewFile(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || len(f.Sections) != 1 || f.Sections[0].Name != ".rsrc" {
		t.Fatalf("Kopf: %x %d", f.Machine, len(f.Sections))
	}
	s := f.Sections[0]
	if len(s.Relocs) != len(sizes)+1 || len(f.Symbols) != 1 || f.Symbols[0].Name != ".rsrc" {
		t.Fatalf("Relocations %d, Symbole %d", len(s.Relocs), len(f.Symbols))
	}
	data, _ := s.Data()
	le := binary.LittleEndian
	// Jede Datenbeschreibung zeigt auf ein Blob im Abschnitt; die Icons
	// sind gültige PNGs in der angegebenen Größe.
	for i, r := range s.Relocs {
		if r.Type != relAMD64Addr32NB || r.SymbolTableIndex != 0 {
			t.Fatalf("Relocation %d: %+v", i, r)
		}
		off, size := le.Uint32(data[r.VirtualAddress:]), le.Uint32(data[r.VirtualAddress+4:])
		blob := data[off : off+size]
		if i == len(sizes) {
			if le.Uint16(blob[4:]) != uint16(len(sizes)) {
				t.Errorf("Gruppe: %d Einträge", le.Uint16(blob[4:]))
			}
			continue
		}
		img, err := png.Decode(bytes.NewReader(blob))
		if err != nil || img.Bounds().Dx() != sizes[i] {
			t.Errorf("Icon %d: %v", i, err)
		}
	}
}

func TestRenderCorners(t *testing.T) {
	src, _ := os.ReadFile(filepath.Join(root, defaultSVG))
	l, err := parse(string(src))
	if err != nil {
		t.Fatal(err)
	}
	img := l.render(64)
	if img.NRGBAAt(0, 0).A != 0 {
		t.Error("Ecke nicht durchsichtig")
	}
	if c := img.NRGBAAt(32, 4); c != l.bg {
		t.Errorf("Hintergrund oben Mitte: %v", c)
	}
	// Mitte des gelben Winkels: auf der Linie von (18,32) nach (32,18).
	if c := img.NRGBAAt(25, 24); c != l.marks[0].col {
		t.Errorf("gelber Winkel: %v", c)
	}
}

func TestParseRejects(t *testing.T) {
	src, _ := os.ReadFile(filepath.Join(root, defaultSVG))
	ok := string(src)
	for name, s := range map[string]string{
		"Kreis":        strings.Replace(ok, "</svg>", `<circle r="3"/></svg>`, 1),
		"Bogen":        strings.Replace(ok, "M18 32 L32 18", "M18 32 A5 5 0 0 1 32 18", 1),
		"zweites Rect": strings.Replace(ok, "<g ", `<rect width="1" height="1" rx="0" fill="#000000"/><g `, 1),
		"gerade Linie": strings.Replace(ok, "M18 32 L32 18 L46 32", "M18 32 L32 32 L46 32", 1),
		"Rundung":      strings.Replace(ok, `stroke-linejoin="miter"`, `stroke-linejoin="round"`, 1),
	} {
		if s == ok {
			t.Fatalf("%s: Ersetzung griff nicht", name)
		}
		if _, err := parse(s); err == nil {
			t.Errorf("%s angenommen", name)
		}
	}
}
