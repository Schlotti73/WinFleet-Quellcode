package web

import (
	"encoding/csv"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Zeitverlauf der Seite Speicher (B4): ein Messpunkt je Tag, den der Dienst
// aus backup/health.json festhält (recordHistory in cmd/winfleet-server).
// Die Diagramme entstehen hier als SVG, ohne Skript: Die CSP erlaubt keine
// Inline-Styles, und die Tooltips kommen aus <title>.

// historyRanges sind die wählbaren Zeiträume in Tagen, 0 heißt alles.
var historyRanges = []struct {
	Days  int
	Label string
}{{30, "30 Tage"}, {90, "90 Tage"}, {365, "1 Jahr"}, {0, "alles"}}

const historyDefault = 90

type historyView struct {
	Days   int // gewählter Zeitraum
	Ranges []historyRange
	Charts []chart
	Rows   []historyRow // neueste zuerst
	First  string       // erster Messpunkt überhaupt
}

type historyRange struct {
	Days  int
	Label string
	On    bool
}

type historyRow struct {
	Day       string
	Stored    int64
	Growth    string
	Logical   int64
	Factor    string
	Rate      string
	Snapshots int
	Used      string
}

// chart ist ein kleines Diagramm mit einer Reihe. Koordinaten sind
// Einheiten der viewBox.
type chart struct {
	Title, Value, Sub, Label string
	W, H                     int
	Left, Right, Base, TickX float64
	Grid                     []gridLine
	XLabels                  []xLabel
	Line, Area               string // Pfade, leer bei Balken
	Bars                     []chartBar
	Hits                     []chartHit
	End                      *chartHit // letzter Punkt einer Linie
}

type gridLine struct {
	Y     float64
	Label string
}

type xLabel struct {
	X      float64
	Label  string
	Anchor string
}

type chartBar struct {
	X, Y, W, H float64
	Neg        bool
}

type chartHit struct {
	X, Y, HitX, HitW float64
	Title            string
}

// Maße der Diagramme: schmal genug, dass die Schrift auf halber
// Seitenbreite lesbar bleibt.
const (
	chartW, chartH = 420, 170
	chartL, chartR = 52, 8
	chartT, chartB = 10, 22
)

// historyPoint ist ein Messpunkt mit seinem Abstand zum vorigen.
type historyPoint struct {
	store.StoragePoint
	day    time.Time // Mitternacht UTC, nur zum Rechnen in Tagen
	growth float64   // Zuwachs je Tag zum vorigen Messpunkt
	gap    int       // Tage seit dem vorigen Messpunkt, 0 beim ersten
}

func parseDay(s string) (time.Time, bool) {
	t, err := time.ParseInLocation(time.DateOnly, s, time.UTC)
	return t, err == nil
}

func dayLabel(t time.Time) string { return t.Format("02.01.2006") }

// historyDays liest den Zeitraum aus der Anfrage.
func historyDays(r *http.Request) int {
	if d, err := strconv.Atoi(r.URL.Query().Get("tage")); err == nil {
		for _, h := range historyRanges {
			if h.Days == d {
				return d
			}
		}
	}
	return historyDefault
}

// buildHistory bereitet die Messpunkte für den Zeitraum days bis heute auf.
func buildHistory(all []store.StoragePoint, days int, now time.Time) historyView {
	v := historyView{Days: days}
	for _, h := range historyRanges {
		v.Ranges = append(v.Ranges, historyRange{h.Days, h.Label, h.Days == days})
	}
	var pts []historyPoint
	for _, p := range all {
		d, ok := parseDay(p.Day)
		if !ok {
			continue
		}
		hp := historyPoint{StoragePoint: p, day: d}
		if n := len(pts); n > 0 {
			prev := pts[n-1]
			hp.gap = int(d.Sub(prev.day).Hours()/24 + 0.5)
			if hp.gap > 0 {
				hp.growth = float64(p.Stored-prev.Stored) / float64(hp.gap)
			}
		}
		pts = append(pts, hp)
	}
	if len(pts) == 0 {
		return v
	}
	v.First = dayLabel(pts[0].day)
	today, _ := parseDay(now.Local().Format(time.DateOnly))
	if last := pts[len(pts)-1].day; last.After(today) {
		today = last
	}
	from := pts[0].day
	if days > 0 {
		if f := today.AddDate(0, 0, -(days - 1)); f.After(from) {
			from = f
		}
	}
	var in []historyPoint
	for _, p := range pts {
		if !p.day.Before(from) {
			in = append(in, p)
		}
	}
	if len(in) == 0 {
		return v
	}
	span := int(today.Sub(from).Hours()/24+0.5) + 1
	x := func(d time.Time) float64 {
		i := d.Sub(from).Hours() / 24
		return chartL + (i+0.5)*float64(chartW-chartL-chartR)/float64(span)
	}
	slot := float64(chartW-chartL-chartR) / float64(span)
	period := dayLabel(from) + " bis " + dayLabel(today)

	// Gespeichert.
	var stored []series
	for _, p := range in {
		t := dayLabel(p.day) + ": " + size(p.Stored) + " gespeichert"
		if p.Total > 0 {
			t += fmt.Sprintf(", Laufwerk %s von %s belegt", size(p.Used), size(p.Total))
		}
		stored = append(stored, series{p.day, float64(p.Stored), t})
	}
	last := in[len(in)-1]
	c := lineChart(stored, x, slot, sizeTick)
	c.Title, c.Value = "Gespeichert", size(last.Stored)
	c.Sub = "Packs im Repository nach Deduplizierung und Kompression"
	c.Label = fmt.Sprintf("Gespeichert vom %s: von %s auf %s", period, size(in[0].Stored), size(last.Stored))
	c.XLabels = xLabels(from, today, x)
	v.Charts = append(v.Charts, c)

	// Zuwachs je Tag.
	var growth []series
	var med []float64
	for _, p := range in {
		if p.gap == 0 {
			continue
		}
		t := dayLabel(p.day) + ": " + signedSize(p.growth)
		if p.gap > 1 {
			t += fmt.Sprintf(" je Tag, Mittel über %d Tage", p.gap)
		}
		growth = append(growth, series{p.day, p.growth, t})
		med = append(med, p.growth)
	}
	c = barChart(growth, x, slot, sizeTick)
	c.Title = "Zuwachs je Tag"
	c.Sub = "netto: neu gespeichert minus aufgeräumt"
	if len(med) > 0 {
		c.Value = signedSize(med[len(med)-1])
		c.Sub = "Median " + signedSize(median(med)) + "; " + c.Sub
		c.Label = fmt.Sprintf("Zuwachs je Tag vom %s, Median %s", period, signedSize(median(med)))
	} else {
		c.Value = "–"
		c.Label = "Zuwachs je Tag: erst ab dem zweiten Messpunkt"
	}
	c.XLabels = xLabels(from, today, x)
	v.Charts = append(v.Charts, c)

	// Faktor der Deduplizierung und Kompressionsrate.
	var fs, rs []series
	for _, p := range in {
		if p.Unique <= 0 || p.Logical <= 0 {
			continue
		}
		f := float64(p.Logical) / float64(p.Unique)
		fs = append(fs, series{p.day, f, dayLabel(p.day) + ": " + factor(p.Logical, p.Unique) + ", " + size(p.Logical) + " auf " + size(p.Unique)})
		r := 100 * (1 - float64(p.Stored)/float64(p.Unique))
		rs = append(rs, series{p.day, r, dayLabel(p.day) + ": Kompression " + percentSaved(p.Unique, p.Stored) + ", " + size(p.Unique) + " auf " + size(p.Stored)})
	}
	c = lineChart(fs, x, slot, func(v float64) string { return num(v) + "×" })
	c.Title, c.Value = "Deduplizierung", factor(last.Logical, last.Unique)
	c.Sub = "Daten in allen Ständen geteilt durch Daten nach Deduplizierung"
	c.Label = "Faktor der Deduplizierung vom " + period
	c.XLabels = xLabels(from, today, x)
	v.Charts = append(v.Charts, c)

	c = lineChart(rs, x, slot, func(v float64) string { return num(v) + " %" })
	c.Title, c.Value = "Kompression", percentSaved(last.Unique, last.Stored)
	c.Sub = "Ersparnis durch zstd nach der Deduplizierung"
	c.Label = "Kompressionsrate vom " + period
	c.XLabels = xLabels(from, today, x)
	v.Charts = append(v.Charts, c)

	for i := len(in) - 1; i >= 0; i-- {
		p := in[i]
		row := historyRow{Day: dayLabel(p.day), Stored: p.Stored, Growth: "–", Logical: p.Logical,
			Factor: factor(p.Logical, p.Unique), Rate: percentSaved(p.Unique, p.Stored), Snapshots: p.Snapshots, Used: "–"}
		if p.gap > 0 {
			row.Growth = signedSize(p.growth)
			if p.gap > 1 {
				row.Growth += fmt.Sprintf(" (Mittel über %d Tage)", p.gap)
			}
		}
		if p.Total > 0 {
			row.Used = size(p.Used) + " von " + size(p.Total)
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

type series struct {
	day   time.Time
	v     float64
	title string
}

// frame legt Gitter und Maßstab fest und liefert die Abbildung auf y.
func frame(c *chart, lo, hi float64, tick func(float64) string) func(float64) float64 {
	c.W, c.H, c.Left, c.Right, c.TickX = chartW, chartH, chartL, chartW-chartR, chartL-6
	lo, hi, step := niceScale(lo, hi, 5)
	ph := float64(chartH - chartT - chartB)
	y := func(v float64) float64 { return round1(chartT + ph*(hi-v)/(hi-lo)) }
	for i := 0; lo+float64(i)*step <= hi+step/2; i++ {
		v := lo + float64(i)*step
		c.Grid = append(c.Grid, gridLine{y(v), tick(v)})
	}
	c.Base = y(math.Max(lo, 0))
	return y
}

func lineChart(s []series, x func(time.Time) float64, slot float64, tick func(float64) string) chart {
	var c chart
	lo, hi := 0.0, 0.0
	for _, p := range s {
		hi = math.Max(hi, p.v)
		lo = math.Min(lo, p.v)
	}
	y := frame(&c, lo, hi, tick)
	var line, area strings.Builder
	for i, p := range s {
		px, py := round1(x(p.day)), y(p.v)
		if i == 0 {
			fmt.Fprintf(&line, "M%g,%g", px, py)
			fmt.Fprintf(&area, "M%g,%gL%g,%g", px, c.Base, px, py)
		} else {
			fmt.Fprintf(&line, "L%g,%g", px, py)
			fmt.Fprintf(&area, "L%g,%g", px, py)
		}
		c.Hits = append(c.Hits, hit(px, py, slot, p.title))
	}
	if len(s) > 1 {
		c.Line = line.String()
		fmt.Fprintf(&area, "L%g,%gZ", round1(x(s[len(s)-1].day)), c.Base)
		c.Area = area.String()
	}
	if len(s) > 0 {
		end := c.Hits[len(c.Hits)-1]
		c.End = &end
	}
	return c
}

func barChart(s []series, x func(time.Time) float64, slot float64, tick func(float64) string) chart {
	var c chart
	lo, hi := 0.0, 0.0
	for _, p := range s {
		hi = math.Max(hi, p.v)
		lo = math.Min(lo, p.v)
	}
	y := frame(&c, lo, hi, tick)
	// Zwischen den Balken bleibt eine Lücke, solange Platz ist.
	w := slot - math.Min(2, slot/3)
	w = math.Min(w, 18)
	for _, p := range s {
		px, py := x(p.day), y(p.v)
		b := chartBar{X: round1(px - w/2), W: round1(w), Neg: p.v < 0}
		b.Y, b.H = math.Min(py, c.Base), math.Abs(py-c.Base)
		if b.H < 1 && p.v != 0 {
			b.H = 1 // auch kleiner Zuwachs bleibt sichtbar
			if b.Neg {
				b.Y = c.Base
			} else {
				b.Y = c.Base - 1
			}
		}
		c.Bars = append(c.Bars, b)
		c.Hits = append(c.Hits, hit(round1(px), py, slot, p.title))
	}
	return c
}

func hit(x, y, slot float64, title string) chartHit {
	w := math.Max(slot, 6) // Ziel für die Maus größer als die Marke
	return chartHit{X: x, Y: y, HitX: round1(x - w/2), HitW: round1(w), Title: title}
}

// xLabels beschriftet Anfang und Ende, bei mehr als zwei Wochen auch die Mitte.
func xLabels(from, to time.Time, x func(time.Time) float64) []xLabel {
	f := func(t time.Time) string { return t.Format("02.01.") }
	out := []xLabel{{round1(x(from)), f(from), "start"}}
	if days := to.Sub(from).Hours() / 24; days >= 14 {
		mid := from.AddDate(0, 0, int(days/2))
		out = append(out, xLabel{round1(x(mid)), f(mid), "middle"})
	}
	if to.After(from) {
		out = append(out, xLabel{round1(x(to)), f(to), "end"})
	}
	return out
}

// niceScale rundet den Bereich auf glatte Schritte von 1, 2 oder 5 mal einer
// Zehnerpotenz, mit etwa n Schritten.
func niceScale(lo, hi float64, n int) (float64, float64, float64) {
	if hi <= lo {
		hi = lo + 1
	}
	raw := (hi - lo) / float64(n)
	mag := math.Pow(10, math.Floor(math.Log10(raw)))
	step := 10 * mag
	for _, m := range []float64{1, 2, 5} {
		if raw <= m*mag {
			step = m * mag
			break
		}
	}
	return math.Floor(lo/step) * step, math.Ceil(hi/step) * step, step
}

func median(v []float64) float64 {
	s := slices.Sorted(slices.Values(v))
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// num schreibt eine Zahl der Achse deutsch, ohne Rundungsreste: 0,3.
func num(v float64) string {
	s := strconv.FormatFloat(math.Round(v*1e6)/1e6, 'f', -1, 64)
	if strings.HasPrefix(s, "-") {
		s = "−" + s[1:]
	}
	return strings.Replace(s, ".", ",", 1)
}

// sizeTick beschriftet eine Achse: 200 GB statt 200,0 GB.
func sizeTick(v float64) string {
	if v == 0 {
		return "0"
	}
	if v < 0 {
		return "−" + sizeTick(-v)
	}
	return trimZero(size(int64(v)))
}

func trimZero(s string) string { return strings.Replace(s, ",0 ", " ", 1) }

// signedSize schreibt einen Zuwachs mit Vorzeichen.
func signedSize(v float64) string {
	switch {
	case v > 0:
		return "+" + size(int64(v+0.5))
	case v < 0:
		return "−" + size(int64(-v+0.5))
	}
	return "0 Byte"
}

// getHistoryCSV liefert alle Messpunkte als CSV für die Hochrechnung nach
// dem Pilot: je Tag eine Zeile „alle“ und eine je PC, Größen in Byte.
func (s *Server) getHistoryCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all, err := s.Store.StorageHistory(ctx, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	agents, err := s.Store.ListAgents(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names := map[string]string{}
	for _, a := range agents {
		names[a.ID] = a.Hostname
	}
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "winfleet-speicher-verlauf-"+s.Now().Local().Format("20060102")+".csv"))
	w.Write([]byte("\ufeff")) // damit Excel die Umlaute erkennt
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	cw.Write([]string{"Tag", "Stand", "PC", "Name", "Stände", "Daten in allen Ständen", "nach Deduplizierung", "gespeichert", "nur dieser PC", "gemeinsam", "Packs", "Laufwerk belegt", "Laufwerk Größe"})
	for _, p := range all {
		at := p.At.Local().Format("2006-01-02 15:04")
		cw.Write([]string{p.Day, at, "alle", "", strconv.Itoa(p.Snapshots), n(p.Logical), n(p.Unique), n(p.Stored), "", "", strconv.Itoa(p.Packs), n(p.Used), n(p.Total)})
		for _, c := range p.PCs {
			cw.Write([]string{p.Day, at, c.PC, csvSafe(names[c.PC]), strconv.Itoa(c.Snapshots), n(c.Logical), "", "", n(c.Own), n(c.Shared), "", "", ""})
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.Log.Warn("Zeitverlauf als CSV", "err", err)
	}
}

// csvSafe entschärft Namen, die eine Tabellenkalkulation als Formel läse;
// Hostnamen melden die PCs selbst.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
