package backuprepo

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"
)

// volumeOf ist in Tests ersetzbar, denn dort liegt alles auf einem Volume.
var volumeOf = VolumeID

// CheckSheetPath prüft den Speicherort des Druckblatts (I11): nicht im
// Datenordner und nicht auf dem Volume des Repositorys, denn wer beides in
// die Hand bekommt, liest alle Sicherungen.
func CheckSheetPath(data, repoPath, sheet string) error {
	if sheet == "" {
		return errors.New("Speicherort des Druckblatts fehlt (-sheet)")
	}
	if inside(data, sheet) {
		return errors.New("das Druckblatt darf nicht im Datenordner liegen")
	}
	sv, err := volumeOf(sheet)
	if err != nil {
		return err
	}
	rv, err := volumeOf(repoPath)
	if err != nil {
		return err
	}
	if sv == rv {
		return errors.New("das Druckblatt darf nicht auf dem Volume des Repositorys liegen")
	}
	if _, err := os.Stat(sheet); err == nil {
		return fmt.Errorf("%s gibt es schon", sheet)
	}
	return nil
}

// WriteSheet schreibt das Druckblatt: eine einzelne Offline-HTML-Datei im
// Format A4 mit Code, ID des Repositorys, Datum, Schritten im Notfall und
// einem Feld für die Verwahrung.
func WriteSheet(data string, c Config, code, sheet string, now time.Time) error {
	if err := CheckSheetPath(data, c.Path, sheet); err != nil {
		return err
	}
	var buf bytes.Buffer
	err := sheetTmpl.Execute(&buf, map[string]any{
		"Groups":  strings.Split(code, "-"),
		"ID":      c.ID.String(),
		"Path":    c.Path,
		"Created": c.Created.Local().Format("02.01.2006"),
		"Printed": now.Local().Format("02.01.2006 15:04"),
	})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(sheet, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		os.Remove(sheet)
		return err
	}
	return f.Close()
}

var sheetTmpl = template.Must(template.New("sheet").Parse(`<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>WinFleet: Wiederherstellungscode der Datensicherung</title>
<style>
@page { size: A4; margin: 18mm; }
body { font-family: "Segoe UI", Arial, sans-serif; color: #111; font-size: 11pt; line-height: 1.45; max-width: 174mm; margin: 0 auto; }
h1 { font-size: 17pt; margin: 0 0 4mm; color: #0F766E; }
h2 { font-size: 12pt; margin: 7mm 0 2mm; }
.code { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3mm 6mm; margin: 5mm 0; padding: 5mm; border: 0.6mm solid #111; border-radius: 2mm; }
.code span { font-family: Consolas, "Courier New", monospace; font-size: 20pt; letter-spacing: 1.5mm; text-align: center; }
table { border-collapse: collapse; width: 100%; }
td { padding: 1.2mm 2mm; vertical-align: top; border-bottom: 0.2mm solid #ccc; }
td:first-child { width: 42mm; color: #444; }
.mono { font-family: Consolas, "Courier New", monospace; word-break: break-all; }
.warn { border-left: 1.5mm solid #D97706; padding: 2mm 4mm; background: #FEF3C7; }
.field { border-bottom: 0.3mm solid #111; height: 9mm; }
ol { padding-left: 6mm; margin: 0; }
</style>
</head>
<body>
<h1>WinFleet: Wiederherstellungscode der Datensicherung</h1>
<p class="warn">Wer diesen Code und die Platte des Repositorys hat, kann alle Sicherungen lesen. Verwahrung nur im Passwortmanager und dieses Blatt im Tresor. Die Datei nach dem Drucken löschen.</p>

<div class="code">{{range .Groups}}<span>{{.}}</span>{{end}}</div>
<p>Zeichen ohne Verwechslung: Es gibt kein O, I, L und U. Groß- und Kleinschreibung zählen nicht, Bindestriche sind beliebig.</p>

<table>
<tr><td>Repository-ID</td><td class="mono">{{.ID}}</td></tr>
<tr><td>Ort beim Anlegen</td><td class="mono">{{.Path}}</td></tr>
<tr><td>Angelegt am</td><td>{{.Created}}</td></tr>
<tr><td>Blatt erzeugt am</td><td>{{.Printed}}</td></tr>
</table>

<h2>Im Notfall</h2>
<ol>
<li><b>Nur der Server ist ausgefallen:</b> einen neuen Server aus der letzten Serversicherung (.wfbak) wiederherstellen, mit <span class="mono">winfleet-server restore</span>. Der Schlüssel des Repositorys ist darin, dieser Code wird nicht gebraucht.</li>
<li><b>Auch die Serversicherung fehlt:</b> die Platte des Repositorys an einen Rechner anschließen, <span class="mono">winfleet-restore.exe</span> starten und diesen Code eingeben. Es liest die Stände nur, es verändert nichts.</li>
<li><b>Hyper-V-VM mit vTPM auf einem anderen Host starten:</b> Die Guardian-Zertifikate des alten Hosts sind nur mit diesem Code lesbar. Ohne sie startet eine VM mit BitLocker auf dem vTPM nicht.</li>
<li><b>Ohne Notfall prüfen:</b> <span class="mono">winfleet-server backup-repo verify-code</span> fragt den Code ab und vermerkt die Prüfung im Audit-Log.</li>
</ol>
<p>Ohne diesen Code und ohne den Server lassen sich die Sicherungen nicht lesen. Eine neue Fassung dieses Blatts erzeugt <span class="mono">backup-repo print-sheet</span>, aber nur nach Eingabe des Codes.</p>

<h2>Verwahrung</h2>
<table>
<tr><td>Verwahrt am</td><td class="field"></td></tr>
<tr><td>Ort</td><td class="field"></td></tr>
<tr><td>Von</td><td class="field"></td></tr>
</table>
</body>
</html>
`))
