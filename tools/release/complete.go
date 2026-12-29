package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// sumsFile schreibt build als letzte Datei. Fehlt sie, war der Bau noch
// nicht fertig, als der Ordner kopiert wurde.
const sumsFile = "SHA256SUMS.txt"

const txtCopyAgain = "Den Ordner auf dem Transport-Stick löschen und nach dem Ende des Baus neu kopieren"

// checkComplete prüft vor dem Signieren, dass der Release-Ordner so
// angekommen ist, wie build ihn geschrieben hat: jede Datei aus
// SHA256SUMS.txt da und unverändert, keine weitere, die ins Paket käme oder
// daneben läge. Es nennt alle Abweichungen auf einmal.
//
// Signaturen bleiben außen vor: Sie entstehen erst hier, ändern sich nach
// einem Schlüsselwechsel und werden ohnehin geprüft. Ebenso Manifeste eines
// Schlüsselwechsels, die erst der Signier-Rechner in den Ordner legt.
func checkComplete(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, sumsFile))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Release-Ordner unvollständig: %s fehlt. %s", sumsFile, txtCopyAgain)
	}
	if err != nil {
		return err
	}
	sums, err := parseSums(b)
	if err != nil {
		return fmt.Errorf("%w. %s", err, txtCopyAgain)
	}
	var names, bad []string
	for n := range sums {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if strings.HasSuffix(n, ".sig") {
			continue
		}
		switch got, _, err := fileSum(filepath.Join(dir, n)); {
		case errors.Is(err, os.ErrNotExist):
			bad = append(bad, n+" fehlt")
		case err != nil:
			return err
		case got != sums[n]:
			bad = append(bad, n+" ist verändert oder unvollständig kopiert")
		}
	}
	have, err := release.PackageNames(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, release.RestoreFile)); err == nil {
		have = append(have, release.RestoreFile)
	}
	for _, n := range have {
		if n == sumsFile || strings.HasSuffix(n, ".sig") || strings.HasPrefix(n, release.KindKeyChange+"-") {
			continue
		}
		if _, ok := sums[n]; !ok {
			bad = append(bad, n+" steht nicht in "+sumsFile)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("Release-Ordner passt nicht zu %s:\n  %s\n%s", sumsFile, strings.Join(bad, "\n  "), txtCopyAgain)
	}
	return nil
}

// parseSums liest die Zeilen, die writeSums schreibt: SHA-256, zwei
// Leerzeichen, Dateiname ohne Ordner.
func parseSums(b []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(sum) != 64 || name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) {
			return nil, fmt.Errorf("%s ist beschädigt", sumsFile)
		}
		out[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", sumsFile, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s ist leer", sumsFile)
	}
	return out, nil
}

// checkSetups verlangt zu jedem MSI ein Setup-Manifest derselben Version.
// Der Server übergeht ein MSI ohne Manifest ohne Fehler; das Setup fehlte
// dann erst auf der Token-Seite. Gilt auch für das fertige Paket.
func checkSetups(dir string, items []item) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "winfleet-agent-") || !strings.HasSuffix(n, ".msi") {
			continue
		}
		if !slices.ContainsFunc(items, func(it item) bool { return it.kind == release.KindSetup && it.setup.File == n }) {
			v := strings.TrimSuffix(strings.TrimPrefix(n, "winfleet-agent-"), ".msi")
			return fmt.Errorf("%s ohne Setup-Manifest %s", n, release.ManifestFile(release.KindSetup, v))
		}
	}
	return nil
}
