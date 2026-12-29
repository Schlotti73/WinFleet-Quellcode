package runner

import (
	"os"
	"path/filepath"
)

// clearDir leert dir: Alles darin wird gelöscht, dir selbst bleibt. Der
// Inhalt wird nie gelesen. Ein Eintrag, der sich nicht löschen lässt (etwa
// noch geöffnet), bleibt liegen und steht in failed; die Prüfung der Rechte
// danach entscheidet, ob der Lauf trotzdem starten darf.
//
// Hintergrund (Pilot 2026-12-19): Ein Installer hatte in TEMP eine Datei mit
// einem Rechte-Eintrag mit Bedingung (ACE-Typ 9) liegen lassen. Weil die
// Prüfung den ganzen Agent-Ordner umfasst, scheiterte danach jedes Skript.
func clearDir(dir string) (removed []string, failed map[string]error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, map[string]error{dir: err}
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		// RemoveAll folgt keinen Links und Verbindungspunkten, es entfernt
		// nur den Eintrag selbst.
		if err := os.RemoveAll(p); err != nil {
			if failed == nil {
				failed = map[string]error{}
			}
			failed[e.Name()] = err
			continue
		}
		removed = append(removed, e.Name())
	}
	return removed, failed
}

// clearTemp leert TempDir vor einem Lauf und schreibt ins Log, was dabei
// geschah.
func (r *Runner) clearTemp() {
	if r.TempDir == "" {
		return
	}
	removed, failed := clearDir(r.TempDir)
	if r.Log == nil {
		return
	}
	if len(removed) > 0 {
		shown := removed
		if len(shown) > 10 {
			shown = shown[:10]
		}
		r.Log.Info("Temp-Ordner vor dem Lauf geleert", "anzahl", len(removed), "einträge", shown)
	}
	for name, err := range failed {
		r.Log.Warn("Eintrag im Temp-Ordner nicht gelöscht", "eintrag", name, "err", err)
	}
}
