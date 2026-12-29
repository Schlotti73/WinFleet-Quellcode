package backuprepo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// MarkerName ist die Markierungsdatei (I13): Ein Ordner mit ihr wird nicht
// gesichert. Die Markierungen des Servers bestätigt er selbst für seinen
// eigenen PC; die übrigen wirken erst nach Bestätigung im Webinterface.
const MarkerName = ".winfleet-nobackup"

// Inhalte der Markierungen des Servers. Sie nennen den Zweck und bleiben
// gleich, denn eine Bestätigung gilt für den SHA-256 des Inhalts.
const (
	MarkerData   = "angelegt vom WinFleet-Server: Datenordner\n"
	MarkerRepo   = "angelegt vom WinFleet-Server: Repository der Datensicherung\n"
	MarkerWfbak  = "angelegt vom WinFleet-Server: Ziel der Serversicherung\n"
	maxMarkerLen = 4 << 10
)

// EnsureMarker legt die Markierung in dir an oder stellt Inhalt und
// Attribute wieder her: versteckt und Systemdatei, damit der Explorer sie in
// der Grundeinstellung nicht zeigt. Die Rechte erbt sie vom geschützten
// Ordner.
func EnsureMarker(dir, content string) error {
	path := filepath.Join(dir, MarkerName)
	old, err := os.ReadFile(path)
	switch {
	case err == nil && bytes.Equal(old, []byte(content)):
		return setHidden(path)
	case err == nil:
		// Eine versteckte Systemdatei lässt sich unter Windows nicht
		// überschreiben, ohne die Attribute vorher zu löschen.
		if err := clearAttrs(path); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	return setHidden(path)
}

// MarkerOK meldet, ob in dir die Markierung mit diesem Inhalt liegt.
func MarkerOK(dir, content string) bool {
	f, err := os.Open(filepath.Join(dir, MarkerName))
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, maxMarkerLen+1)
	n, _ := f.Read(b)
	return bytes.Equal(b[:n], []byte(content))
}

// OwnMarker ist eine Markierung des Servers mit Volume und Pfad, wie die
// Sicherungs-Policy sie nennt.
type OwnMarker struct {
	Marker  protocol.Marker
	Content string
}

// OwnMarkers liefert die Markierungen, die der Server angelegt hat und die
// unverändert daliegen (Datenordner, Repository, zweite Kopien, Ziel der
// Serversicherung wfbak), und die Volumes von Repository und Kopien (I13).
// Der Server trägt sie als bestätigt für alle PCs ein; wirken können sie
// nur auf seinem eigenen, denn Volume-GUIDs sind eindeutig. Was auf einem
// Netzlaufwerk oder unter Linux liegt, hat keine Volume-GUID und fehlt.
func OwnMarkers(data, wfbak string) ([]OwnMarker, []string, []Problem) {
	type dir struct{ path, content string }
	dirs := []dir{{data, MarkerData}}
	var vols []string
	var problems []Problem
	c, err := LoadConfig(data)
	switch {
	case err == nil:
		dirs = append(dirs, dir{c.Path, MarkerRepo})
		repoDirs := []string{c.Path}
		for _, cp := range c.Copies {
			dirs = append(dirs, dir{cp.Path, MarkerCopy})
			repoDirs = append(repoDirs, cp.Path)
		}
		for _, d := range repoDirs {
			if g, _, err := volumePath(d); err == nil {
				vols = append(vols, g)
			}
		}
	case !errors.Is(err, ErrNotConfigured):
		problems = append(problems, Problem{"Einrichtung", err})
	}
	if wfbak != "" {
		dirs = append(dirs, dir{wfbak, MarkerWfbak})
	}
	var out []OwnMarker
	for _, d := range dirs {
		if !MarkerOK(d.path, d.content) {
			continue
		}
		g, rel, err := volumePath(d.path)
		if err != nil {
			continue
		}
		sum := sha256.Sum256([]byte(d.content))
		m := protocol.Marker{Volume: g, Path: rel, SHA256: hex.EncodeToString(sum[:])}
		if err := m.Validate(); err != nil {
			problems = append(problems, Problem{"Markierung in " + d.path, err})
			continue
		}
		out = append(out, OwnMarker{Marker: m, Content: d.content})
	}
	return out, vols, problems
}
