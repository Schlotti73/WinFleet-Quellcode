// Package awake hält den PC während eines Update-Laufs wach (I14): Windows
// soll ihn nicht wegen Leerlaufs in den Energiesparmodus schicken, während
// winget oder Windows Update installieren. Es wirkt nur gegen das
// Einschlafen bei Leerlauf. Deckel zuklappen, Energiesparen aus dem
// Startmenü und Herunterfahren wirken wie bisher; den Bildschirm hält es
// nicht an.
package awake

// Hold hält den PC wach, bis die zurückgegebene Funktion aufgerufen wird.
// Mehrfaches Aufrufen der Freigabe schadet nicht. Gelingt das Wachhalten
// nicht, liefert Hold den Fehler und eine Freigabe, die nichts tut; ein
// Lauf geht dann trotzdem weiter.
func Hold() (release func(), err error) { return hold() }
