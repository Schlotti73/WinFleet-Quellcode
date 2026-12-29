package vss

import "strings"

// Auswahl der Komponenten auf einem Hyper-V-Host (B6).
//
// Ohne Auswahl entscheidet der Hyper-V-Writer selbst, welche VMs er sichert,
// und versetzt solche, die er nicht im Betrieb sichern kann, dafür in den
// gespeicherten Zustand. Der Requestor arbeitet dort deshalb mit Auswahl.
// Dann bekommen aber Writer ohne ausgewählte Komponente keine Ereignisse
// mehr; für alle anderen Writer wählt er darum alles aus, was ganz auf den
// Volumes des Satzes liegt (Verfahren wie im Beispiel vshadow von Microsoft).

const (
	writerHyperV = "66841cd4-6ded-4f4b-8f17-fd23f8ddc3de"
	// Der ASR-Writer beschreibt Platten und Partitionen für eine
	// Wiederherstellung des ganzen Systems; die gibt es hier nicht (S5).
	writerASR = "be000cbe-11fe-4426-9c58-531aa6355fc4"
)

// Options steuert Create.
type Options struct {
	// Select: mit Auswahl von Komponenten, nötig auf einem Hyper-V-Host.
	Select bool
	// VMs sind die IDs der VMs (Kleinbuchstaben), die der Hyper-V-Writer
	// sichern soll; nur mit Select.
	VMs []string
}

// component ist eine Komponente aus den Metadaten eines Writers.
type component struct {
	writer      string // Klasse des Writers, Kleinbuchstaben ohne Klammern
	typ         uint32
	logicalPath string
	name        string
	caption     string
	selectable  bool
	paths       []string // Ordner der Dateien, Umgebungsvariablen aufgelöst
}

func (c component) full() string {
	if c.logicalPath == "" {
		return strings.ToLower(c.name)
	}
	return strings.ToLower(strings.TrimRight(c.logicalPath, `\`) + `\` + c.name)
}

func (c component) under(parent component) bool {
	return strings.HasPrefix(c.full(), parent.full()+`\`)
}

// selectComponents wählt aus den Komponenten eines Writers die aus, die
// ausdrücklich hinzukommen; Unterkomponenten folgen ihnen von selbst.
func selectComponents(all []component, volumes []Volume, vms []string) []component {
	excluded := make([]bool, len(all))
	for i, c := range all {
		switch c.writer {
		case writerASR:
			excluded[i] = true
		case writerHyperV:
			excluded[i] = !containsFold(vms, c.name)
		}
		for _, p := range c.paths {
			if !onVolumes(p, volumes) {
				excluded[i] = true
			}
		}
	}
	// Fehlt eine Unterkomponente, darf auch die Komponente darüber nicht
	// ausgewählt werden, sonst käme sie wieder mit.
	parentOut := make([]bool, len(all))
	for i, c := range all {
		for k, o := range all {
			if excluded[k] && o.under(c) {
				parentOut[i] = true
			}
		}
	}
	ok := func(i int) bool {
		if excluded[i] || parentOut[i] {
			return false
		}
		if all[i].selectable {
			return true
		}
		for _, o := range all {
			if all[i].under(o) {
				return false
			}
		}
		return true // oberste Ebene
	}
	var out []component
	for i, c := range all {
		if !ok(i) {
			continue
		}
		covered := false
		for k, o := range all {
			if k != i && ok(k) && c.under(o) {
				covered = true
			}
		}
		if !covered {
			out = append(out, c)
		}
	}
	return out
}

func containsFold(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, strings.Trim(s, "{}")) {
			return true
		}
	}
	return false
}

// onVolumes meldet, ob der Pfad auf einem der Volumes liegt.
func onVolumes(path string, volumes []Volume) bool {
	_, _, ok := Locate(path, volumes)
	return ok
}

// Locate liefert zu einem vollständigen Pfad das Volume und den Pfad darauf,
// ohne führenden Backslash. Bei eingehängten Ordnern zählt der längste
// Einhängepunkt. Netzwerkpfade und Pfade auf anderen Volumes: ok ist falsch.
//
// Ein Volume, das selbst nicht in volumes steht, aber in einem Ordner eines
// anderen eingehängt ist, erkennt Locate nicht.
func Locate(path string, volumes []Volume) (v Volume, rel string, ok bool) {
	if s, cut := strings.CutPrefix(path, `\\?\`); cut && !strings.HasPrefix(strings.ToLower(s), "volume{") {
		path = s
	}
	low := strings.ToLower(path)
	best := -1
	for _, x := range volumes {
		for _, m := range append([]string{x.Name}, x.Paths...) {
			m = strings.ToLower(strings.TrimRight(m, `\`) + `\`)
			if len(m) > best && (strings.HasPrefix(low, m) || low+`\` == m) {
				best = len(m)
				v, ok = x, true
				rel = ""
				if len(path) > len(m) {
					rel = strings.Trim(path[len(m):], `\`)
				}
			}
		}
	}
	return v, rel, ok
}
