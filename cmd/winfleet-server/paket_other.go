//go:build !windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// foreignBinary: Ohne Windows-Dienst gibt es nichts zu vergleichen.
func foreignBinary() (string, bool) { return "", false }

// selfSwap: Unter Linux und in Docker tauscht sich der Server nicht selbst.
const selfSwap = false

func confirm(q string) bool {
	fmt.Print(q + " (ja/nein): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "ja" || line == "j"
}

// startSwap: Unter Linux und in Docker tauscht sich der Server nicht selbst
// (E30); Agent und Setup sind trotzdem importiert.
func startSwap(_, newExe, to, _ string, out io.Writer) error {
	fmt.Fprintf(out, "Server %s liegt bereit. Unter Linux die Datei %s von Hand einsetzen, in Docker ein neues Image verwenden.\n", to,
		filepath.Join(filepath.Dir(newExe), release.ServerFileLinux))
	return nil
}

// afterUpdate: Einen Eintrag im Startmenü gibt es nur unter Windows.
func afterUpdate(context.Context, *slog.Logger) {}

func swapCmd([]string) error { return errors.New("nur unter Windows") }

func rollbackUpdate(string, store.Actor, io.Writer, func(string) bool) error {
	return errors.New("unter Linux und in Docker die vorige Datei bzw. das vorige Image von Hand einsetzen")
}
