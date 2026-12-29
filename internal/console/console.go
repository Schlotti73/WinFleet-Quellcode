// Package console ist das Menü in der Konsole für Signier-Werkzeug und
// Server (E31): Doppelklick genügt, Punkte mit Nummern, ganze Sätze, Fehler
// mit Lösung. Die Texte selbst liegen je Programm an einer Stelle (E33).
package console

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Item ist ein Menüpunkt. Hidden blendet ihn aus, wenn er gerade nichts zu
// tun hätte; Run führt ihn aus.
type Item struct {
	Group  string
	Label  string
	Hidden func() bool
	Run    func() error
}

// Menu zeigt Kopf und Punkte und führt die Auswahl aus, bis 0 kommt.
type Menu struct {
	Header func() string
	Items  []Item
	// Exit ist der Text für 0.
	Exit string
	IO   *IO
}

// IO kapselt Ein- und Ausgabe, in Tests austauschbar.
type IO struct {
	In  *bufio.Reader
	Out io.Writer
}

// Std ist die Konsole.
func Std() *IO { return &IO{In: bufio.NewReader(os.Stdin), Out: os.Stdout} }

// ErrAbort beendet einen Menüpunkt ohne Fehlermeldung.
var ErrAbort = errors.New("abgebrochen")

// Printf schreibt auf die Ausgabe.
func (c *IO) Printf(format string, a ...any) { fmt.Fprintf(c.Out, format, a...) }

// Line liest eine Zeile ohne Zeilenende. Ein Ende der Eingabe gilt als
// Abbruch.
func (c *IO) Line(prompt string) (string, error) {
	c.Printf("%s", prompt)
	s, err := c.In.ReadString('\n')
	if err != nil && s == "" {
		return "", ErrAbort
	}
	return strings.TrimSpace(s), nil
}

// Ask fragt mit Vorgabe; eine leere Eingabe übernimmt sie.
func (c *IO) Ask(prompt, def string) (string, error) {
	p := prompt
	if def != "" {
		p += " [" + def + "]"
	}
	s, err := c.Line(p + ": ")
	if err != nil {
		return "", err
	}
	if s == "" {
		return def, nil
	}
	return s, nil
}

// Confirm fragt ja/nein; nur „ja“ oder „j“ gilt als Zustimmung.
func (c *IO) Confirm(prompt string) bool {
	s, err := c.Line(prompt + " (ja/nein): ")
	if err != nil {
		return false
	}
	s = strings.ToLower(s)
	return s == "ja" || s == "j"
}

// Word verlangt ein bestimmtes Wort, etwa ein Codewort vor einer
// gefährlichen Aktion.
func (c *IO) Word(prompt, word string) bool {
	s, err := c.Line(prompt + " ")
	return err == nil && s == word
}

// Pause wartet auf Enter, damit ein Fenster nach Doppelklick nicht sofort
// zugeht.
func (c *IO) Pause() {
	c.Line("\nWeiter mit Enter … ")
}

// Choose lässt aus einer Liste wählen; bei nur einem Eintrag fragt es nur
// nach Bestätigung. Liefert den Index.
func (c *IO) Choose(what string, options []string) (int, error) {
	switch len(options) {
	case 0:
		return -1, fmt.Errorf("kein %s gefunden", what)
	case 1:
		c.Printf("%s: %s\n", what, options[0])
		return 0, nil
	}
	c.Printf("%s:\n", what)
	for i, o := range options {
		c.Printf("  %d  %s\n", i+1, o)
	}
	for {
		s, err := c.Line("Nummer (leer = abbrechen): ")
		if err != nil || s == "" {
			return -1, ErrAbort
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		c.Printf("Bitte eine Nummer von 1 bis %d eingeben.\n", len(options))
	}
}

// Run zeigt das Menü, bis 0 gewählt wird.
func (m *Menu) Run() {
	c := m.IO
	if c == nil {
		c = Std()
	}
	for {
		c.Printf("\n%s\n", strings.Repeat("─", 72))
		if m.Header != nil {
			c.Printf("%s\n", m.Header())
		}
		c.Printf("%s\n", strings.Repeat("─", 72))
		var visible []Item
		group := ""
		for _, it := range m.Items {
			if it.Hidden != nil && it.Hidden() {
				continue
			}
			if it.Group != group && it.Group != "" {
				c.Printf("\n %s\n", it.Group)
				group = it.Group
			}
			visible = append(visible, it)
			c.Printf("  %2d  %s\n", len(visible), it.Label)
		}
		exit := m.Exit
		if exit == "" {
			exit = "Beenden"
		}
		c.Printf("\n   0  %s\n\n", exit)
		s, err := c.Line("Auswahl: ")
		if err != nil || s == "0" {
			return
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > len(visible) {
			c.Printf("Bitte eine Nummer aus der Liste eingeben.\n")
			continue
		}
		it := visible[n-1]
		c.Printf("\n== %s ==\n\n", it.Label)
		if err := it.Run(); err != nil && !errors.Is(err, ErrAbort) {
			c.Printf("\nFEHLER: %v\n", err)
		} else if errors.Is(err, ErrAbort) {
			c.Printf("\nAbgebrochen, nichts geändert.\n")
		}
		c.Pause()
	}
}
