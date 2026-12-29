// Package runtimepin nennt das Laufzeitpaket, das zu diesem Agent-Release
// gehört. runtime.json schreibt tools/runtime; sie wird eingecheckt, damit
// jeder Agent-Build genau ein geprüftes Laufzeitpaket kennt.
//
// tools/release kann beim Build einen anderen Pin setzen (alle drei Werte
// per -ldflags -X), etwa für ein Release mit neuem Laufzeitpaket. Das
// Agent-Manifest nennt dann genau diesen Pin.
package runtimepin

import (
	_ "embed"
	"encoding/json"
	"errors"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

//go:embed runtime.json
var raw []byte

// Werte aus -ldflags; leer heißt: runtime.json gilt.
var (
	Version        string
	ZipSHA256      string
	ManifestSHA256 string
)

// Pin liefert den Pin dieses Builds.
func Pin() (runner.Pin, error) {
	if Version != "" || ZipSHA256 != "" || ManifestSHA256 != "" {
		p := runner.Pin{Version: Version, ZipSHA256: ZipSHA256, ManifestSHA256: ManifestSHA256}
		if Version == "" || ZipSHA256 == "" || ManifestSHA256 == "" {
			return p, errors.New("Pin aus dem Build unvollständig")
		}
		return p, p.Valid()
	}
	var p runner.Pin
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	return p, p.Valid()
}
