//go:build !windows

package main

import "errors"

// serviceDataDir: Unter Linux gibt es keinen Dienst, den man fragen könnte.
func serviceDataDir() string { return "" }

// menuCmd: Menü und Assistent gibt es nur unter Windows (E30, E31).
func menuCmd([]string) error {
	return errors.New("das Menü gibt es nur unter Windows; unter Linux die Befehle der Kommandozeile nutzen")
}
