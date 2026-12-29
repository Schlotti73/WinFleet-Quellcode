package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Schlotti73/WinFleet/internal/release"
)

// Lizenzdateien in Go-Modulen und im Laufzeitpaket.
var reLicense = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents|thirdpartynotices|licen[cs]e-3rd-party)(\.(txt|md))?$`)

// Lizenztexte im Laufzeitpaket (PowerShell 7 und Microsoft.WinGet.Client).
// Fehlt einer, schlägt der Build fehl.
var runtimeNotices = []string{
	"pwsh/LICENSE.txt",
	"pwsh/ThirdPartyNotices.txt",
	"module/Microsoft.WinGet.Client/NOTICE.txt",
}

type notice struct {
	title string
	files map[string][]byte
}

// writeNotices schreibt DRITTANBIETER.txt (E32): die Lizenzen der Go-
// Standardbibliothek, aller Module in Agent und Server und der Teile des
// Laufzeitpakets. Fehlt für ein Modul jeder Lizenztext, schlägt der Build
// fehl.
func writeNotices(out, runtimeZip string) error {
	var all []notice
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return fmt.Errorf("go env GOROOT: %w", err)
	}
	std, err := licenseFiles(strings.TrimSpace(string(goroot)))
	if err != nil {
		return fmt.Errorf("Go-Standardbibliothek: %w", err)
	}
	all = append(all, notice{"Go (Standardbibliothek und Laufzeit)", std})

	mods, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}",
		"./cmd/winfleet-agent", "./cmd/winfleet-server").Output()
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(mods))
	var lines []string
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !seen[l] {
			seen[l] = true
			lines = append(lines, l)
		}
	}
	sort.Strings(lines)
	for _, l := range lines {
		title, dir, _ := strings.Cut(l, "\t")
		files, err := licenseFiles(dir)
		if err != nil {
			return fmt.Errorf("Modul %s: %w", title, err)
		}
		all = append(all, notice{"Go-Modul " + title, files})
	}

	if runtimeZip != "" {
		rt, err := zipNotices(runtimeZip)
		if err != nil {
			return err
		}
		all = append(all, notice{"Laufzeitpaket " + filepath.Base(runtimeZip) + " (PowerShell 7, Microsoft.WinGet.Client)", rt})
	}

	var b strings.Builder
	b.WriteString("WinFleet – Lizenzen der mitgelieferten Teile\r\n")
	b.WriteString("============================================\r\n\r\n")
	b.WriteString("WinFleet selbst ist kostenlos nutzbar (siehe LICENSE). Es enthält die folgenden Teile anderer Hersteller\r\n")
	b.WriteString("unter ihren eigenen Lizenzen. Die Texte stehen unverändert darunter.\r\n\r\n")
	for _, n := range all {
		b.WriteString("\r\n" + strings.Repeat("=", 78) + "\r\n" + n.title + "\r\n" + strings.Repeat("=", 78) + "\r\n")
		names := make([]string, 0, len(n.files))
		for name := range n.files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			b.WriteString("\r\n--- " + name + " ---\r\n\r\n")
			b.WriteString(strings.ReplaceAll(strings.ReplaceAll(string(n.files[name]), "\r\n", "\n"), "\n", "\r\n"))
			b.WriteString("\r\n")
		}
	}
	return os.WriteFile(filepath.Join(out, release.NoticesFile), []byte(b.String()), 0o644)
}

func licenseFiles(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if e.Type().IsRegular() && reLicense.MatchString(e.Name()) {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return nil, err
			}
			out[e.Name()] = b
		}
	}
	if len(out) == 0 {
		return nil, errors.New("kein Lizenztext gefunden; Build abgebrochen (E32)")
	}
	return out, nil
}

func zipNotices(path string) (map[string][]byte, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string][]byte{}
	for _, f := range zr.File {
		if !reLicense.MatchString(filepath.Base(f.Name)) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
		out[f.Name] = b
	}
	for _, want := range runtimeNotices {
		if _, ok := out[want]; !ok {
			return nil, fmt.Errorf("Laufzeitpaket %s: %s fehlt; Build abgebrochen (E32)", filepath.Base(path), want)
		}
	}
	return out, nil
}
