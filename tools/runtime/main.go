// runtime baut das Laufzeitpaket des Agents: portables PowerShell 7 und das
// Modul Microsoft.WinGet.Client in fester Version, mit Prüfsummen-Manifest,
// als reproduzierbares ZIP. Danach schreibt es den Pin, den der Agent per
// go:embed übernimmt.
//
// Die Eingaben müssen vorher geprüft sein: Prüfsumme des PowerShell-Releases
// und Microsoft-Signatur von pwsh.exe und den Moduldateien (siehe
// tools/runtime/Fetch-Runtime.ps1). Signiert wird das Paket mit
// tools/release.
//
//	go run ./tools/runtime -pwsh <ordner> -module <ordner> -version 1.0.0
package main

import (
	"archive/zip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

func main() {
	pwsh := flag.String("pwsh", "spike/dist/bundle/pwsh", "Ordner mit portablem PowerShell 7")
	module := flag.String("module", "spike/dist/bundle/module", "Ordner des Moduls Microsoft.WinGet.Client")
	version := flag.String("version", "", "eigene Version des Laufzeitpakets, z. B. 1.0.0")
	keepNet48 := flag.Bool("keep-net48", false, "Teil net48 des Moduls mitliefern (unter PowerShell 7 nicht nötig)")
	out := flag.String("out", "dist/runtime", "Zielordner für das ZIP")
	pin := flag.String("pin", "internal/agent/runtimepin/runtime.json", "Pin-Datei für den Agent, leer: keine schreiben")
	pwshVersion := flag.String("pwsh-version", "", "Version von PowerShell (steht im Manifest des Laufzeitpakets)")
	moduleVersion := flag.String("module-version", "", "Version des Moduls (steht im Manifest des Laufzeitpakets)")
	flag.Parse()
	if *version == "" {
		fail("-version fehlt")
	}
	if err := run(*pwsh, *module, *version, *keepNet48, *out, *pin); err != nil {
		fail(err.Error())
	}
	if *pwshVersion != "" || *moduleVersion != "" {
		info, _ := json.MarshalIndent(map[string]string{"pwsh_version": *pwshVersion, "module_version": *moduleVersion}, "", "  ")
		p := filepath.Join(*out, "winfleet-runtime-"+*version+".info.json")
		if err := os.WriteFile(p, append(info, '\n'), 0o644); err != nil {
			fail(err.Error())
		}
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "Fehler:", msg)
	os.Exit(1)
}

// Fester Zeitstempel, damit gleiche Inhalte das gleiche ZIP ergeben.
var fixedTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

type entry struct {
	rel string // Pfad im Paket
	src string // Quelldatei
}

func collect(root, prefix string, skip func(rel string) bool) ([]entry, error) {
	var out []entry
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if skip != nil && skip(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s: Links sind nicht erlaubt", p)
		}
		if !d.IsDir() {
			out = append(out, entry{rel: prefix + rel, src: p})
		}
		return nil
	})
	return out, err
}

func run(pwshDir, moduleDir, version string, keepNet48 bool, outDir, pinPath string) error {
	if _, err := os.Stat(filepath.Join(pwshDir, "pwsh.exe")); err != nil {
		return fmt.Errorf("pwsh.exe nicht gefunden: %w", err)
	}
	if _, err := os.Stat(filepath.Join(moduleDir, "Microsoft.WinGet.Client.psd1")); err != nil {
		return fmt.Errorf("Modul nicht gefunden: %w", err)
	}
	files, err := collect(pwshDir, "pwsh/", nil)
	if err != nil {
		return err
	}
	mod, err := collect(moduleDir, "module/Microsoft.WinGet.Client/", func(rel string) bool {
		// PSGetModuleInfo.xml stammt von Save-Module und wird nicht gebraucht.
		return rel == "PSGetModuleInfo.xml" || (!keepNet48 && (rel == "net48" || strings.HasPrefix(rel, "net48/")))
	})
	if err != nil {
		return err
	}
	files = append(files, mod...)
	slices.SortFunc(files, func(a, b entry) int { return strings.Compare(a.rel, b.rel) })

	m := runner.Manifest{Version: version, Files: map[string]runner.FileEntry{}}
	for _, f := range files {
		b, err := os.ReadFile(f.src)
		if err != nil {
			return err
		}
		m.Files[f.rel] = runner.FileEntry{Size: int64(len(b)), SHA256: runner.SHA256(b)}
	}
	manifest, err := m.Marshal()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	zipPath := filepath.Join(outDir, "winfleet-runtime-"+version+".zip")
	if err := writeZip(zipPath, files, manifest); err != nil {
		return err
	}
	b, err := os.ReadFile(zipPath)
	if err != nil {
		return err
	}
	p := runner.Pin{Version: version, ZipSHA256: runner.SHA256(b), ManifestSHA256: runner.SHA256(manifest)}
	pj, _ := json.MarshalIndent(p, "", "  ")
	if pinPath == "" {
		pinPath = "(nicht geschrieben)"
	} else if err := os.WriteFile(pinPath, append(pj, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s\n  %d Dateien, %.1f MB gepackt\n  zip_sha256      %s\n  manifest_sha256 %s\n  Pin: %s\n",
		zipPath, len(files), float64(len(b))/(1<<20), p.ZipSHA256, p.ManifestSHA256, pinPath)
	return nil
}

func writeZip(path string, files []entry, manifest []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	add := func(name string, r io.Reader) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: fixedTime})
		if err != nil {
			return err
		}
		_, err = io.Copy(w, r)
		return err
	}
	if err := add(runner.ManifestFile, strings.NewReader(string(manifest))); err != nil {
		return err
	}
	for _, e := range files {
		src, err := os.Open(e.src)
		if err != nil {
			return err
		}
		err = add(e.rel, src)
		src.Close()
		if err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}
