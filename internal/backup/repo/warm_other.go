//go:build !windows

package repo

import "context"

// warm tut hier nichts: Unter Linux gibt das Schließen einer zweiten Datei
// auf dieselbe Datenbank die Sperren frei, die SQLite im selben Prozess
// darauf hält.
func (x *Index) warm(context.Context) {}
