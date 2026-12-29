package tray

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Die vier Zustände unterscheiden sich in Form und Farbe, denn Farbe allein
// sehen nicht alle. Grundform ist das Icon des Agents (.docs/logo): Winkel
// auf Petrol.
//
//	bereit             Winkel auf Petrol
//	arbeitet           Winkel auf Petrol, darunter ein gelber Balken
//	Neustart nötig     Ausrufezeichen auf Orange
//	keine Verbindung   durchgestrichener Winkel auf Grau

type point struct{ x, y float64 }

type shape struct {
	poly []point
	col  color.NRGBA
}

var (
	petrol = color.NRGBA{0x0F, 0x76, 0x6E, 0xFF}
	orange = color.NRGBA{0xC2, 0x41, 0x0C, 0xFF}
	grey   = color.NRGBA{0x6B, 0x72, 0x80, 0xFF}
	white  = color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}
	yellow = color.NRGBA{0xFB, 0xBF, 0x24, 0xFF}
)

// chevron ist ein nach oben offener Winkel der Strichbreite 12, die Spitze
// bei y.
func chevron(y float64) []point {
	const w = 17 // 12·√2
	return []point{{32, y}, {52, y + 20}, {52, y + 20 + w}, {32, y + w}, {12, y + 20 + w}, {12, y + 20}}
}

func rect(x0, y0, x1, y1 float64) []point { return []point{{x0, y0}, {x1, y0}, {x1, y1}, {x0, y1}} }

func icon(state string) (bg color.NRGBA, shapes []shape) {
	switch state {
	case StateWorking:
		return petrol, []shape{{chevron(7), white}, {rect(12, 48, 52, 57), yellow}}
	case StateReboot:
		return orange, []shape{{rect(26, 10, 38, 39), white}, {rect(26, 44, 38, 55), white}}
	case StateOffline:
		// Der graue Rand trennt den Strich vom Winkel.
		return grey, []shape{{chevron(14), white}, {[]point{{2, 13}, {13, 2}, {62, 51}, {51, 62}}, grey}, {[]point{{6, 11}, {11, 6}, {58, 53}, {53, 58}}, white}}
	}
	return petrol, []shape{{chevron(14), white}}
}

// drawIcon zeichnet das Icon in n×n Pixeln mit 8×8 Abtastpunkten je Pixel.
func drawIcon(state string, n int) *image.NRGBA {
	const (
		size   = 64.0
		radius = 8.0
		ss     = 8
	)
	bg, shapes := icon(state)
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	scale := size / float64(n)
	for py := range n {
		for px := range n {
			var r, g, b, hit float64
			for i := range ss * ss {
				p := point{(float64(px) + (float64(i%ss)+0.5)/ss) * scale, (float64(py) + (float64(i/ss)+0.5)/ss) * scale}
				cx, cy := min(max(p.x, radius), size-radius), min(max(p.y, radius), size-radius)
				if math.Hypot(p.x-cx, p.y-cy) > radius {
					continue
				}
				c := bg
				for _, s := range shapes {
					if inside(p, s.poly) {
						c = s.col
					}
				}
				r, g, b, hit = r+float64(c.R), g+float64(c.G), b+float64(c.B), hit+1
			}
			if hit > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r/hit + 0.5), uint8(g/hit + 0.5), uint8(b/hit + 0.5), uint8(255*hit/(ss*ss) + 0.5)})
			}
		}
	}
	return img
}

func inside(p point, poly []point) bool {
	in := false
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		a, b := poly[i], poly[j]
		if (a.y > p.y) != (b.y > p.y) && p.x < (b.x-a.x)*(p.y-a.y)/(b.y-a.y)+a.x {
			in = !in
		}
	}
	return in
}

func iconPNG(state string, n int) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, drawIcon(state, n)); err != nil {
		return nil
	}
	return b.Bytes()
}
