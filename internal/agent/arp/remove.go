package arp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Command ist ein geprüfter Deinstallationsbefehl.
type Command struct {
	Exe  string // absoluter Pfad
	Args string // unverändert aus der Registry, bei MSI fest vorgegeben
}

// Process ist ein laufender Deinstaller mit allen Kindprozessen.
type Process interface {
	// Exited meldet, ob der Hauptprozess beendet ist, und seinen Code.
	Exited() (code uint32, done bool)
	// Empty meldet, ob auch kein Kindprozess mehr läuft.
	Empty() bool
	// Close beendet alles, was noch läuft.
	Close()
}

// ErrNotRemovable: Der Agent lehnt das Entfernen ab; Reason ist einer der
// Gründe protocol.Removal….
type ErrNotRemovable struct{ Reason, Detail string }

func (e *ErrNotRemovable) Error() string {
	t := reasonTexts[e.Reason]
	if t == "" {
		t = "nicht entfernbar (" + e.Reason + ")"
	}
	if e.Detail != "" {
		t += ": " + e.Detail
	}
	return t
}

var reasonTexts = map[string]string{
	protocol.RemovalNoQuiet:  "Das Programm hat keinen stillen Deinstaller, nur am PC entfernbar",
	protocol.RemovalNoRemove: "Der Hersteller hat das Entfernen gesperrt (NoRemove)",
	protocol.RemovalSystem:   "Teil des Systems (SystemComponent)",
	protocol.RemovalAgent:    "WinFleet entfernt sich nicht selbst",
	protocol.RemovalUnsafe:   "Normale Nutzer könnten den Deinstaller ändern",
}

var reProductCode = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$`)

// msiexec steht für die msiexec.exe aus System32; Start setzt den Pfad ein.
const msiexec = "msiexec.exe"

// plan prüft die festen Sperren und liefert den Befehl. Schalter werden nie
// geraten: MSI-Pakete über Windows Installer, alles andere nur mit dem
// eigenen stillen Befehl aus der Registry.
func (s *Software) plan(e Entry) (Command, string, error) {
	switch {
	case s.Own != nil && s.Own(e):
		return Command{}, protocol.RemovalAgent, nil
	case e.NoRemove:
		return Command{}, protocol.RemovalNoRemove, nil
	case e.SystemComponent:
		return Command{}, protocol.RemovalSystem, nil
	}
	if e.MSI && reProductCode.MatchString(e.Key) {
		// Auch hier darf niemand den Eintrag selbst ändern können; die
		// Dateien prüft Windows Installer.
		if err := s.Safe(e, nil); err != nil {
			return Command{}, protocol.RemovalUnsafe, err
		}
		return Command{Exe: msiexec, Args: "/x " + e.Key + " /qn /norestart"}, protocol.RemovalOK, nil
	}
	if strings.TrimSpace(e.QuietUninstall) == "" {
		return Command{}, protocol.RemovalNoQuiet, nil
	}
	c, paths, err := parseCommand(e.QuietUninstall)
	if err != nil {
		return Command{}, protocol.RemovalNoQuiet, err
	}
	if err := s.Safe(e, paths); err != nil {
		return Command{}, protocol.RemovalUnsafe, err
	}
	return c, protocol.RemovalOK, nil
}

// hosts sind Programme, die Code aus ihren Argumenten ausführen. Ein Befehl
// darüber lässt sich nicht an der Datei prüfen. Alles unter C:\Windows gilt
// ohnehin als solcher.
var hosts = map[string]bool{
	"cmd": true, "powershell": true, "powershell_ise": true, "pwsh": true, "wscript": true, "cscript": true, "mshta": true,
	"rundll32": true, "regsvr32": true, "msiexec": true, "conhost": true, "wt": true, "forfiles": true, "explorer": true,
	"python": true, "pythonw": true, "py": true, "java": true, "javaw": true, "node": true, "perl": true, "ruby": true, "bash": true, "sh": true,
}

var rePath = regexp.MustCompile(`(?i)(?:[a-z]:[\\/]|\\\\)[^"]*`)

// parseCommand zerlegt QuietUninstallString in Datei und Argumente. paths
// sind alle Pfade darin, auch die in Argumenten.
func parseCommand(raw string) (c Command, paths []string, err error) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) || len(raw) > 4096 {
		return c, nil, errors.New("Befehl mit Steuerzeichen oder zu lang")
	}
	if rest, ok := strings.CutPrefix(raw, `"`); ok {
		exe, args, ok := strings.Cut(rest, `"`)
		if !ok {
			return c, nil, errors.New("Anführungszeichen ohne Ende")
		}
		c = Command{Exe: exe, Args: strings.TrimSpace(args)}
	} else {
		// Ohne Anführungszeichen endet die Datei am ersten „.exe“, auf das
		// ein Leerzeichen oder nichts folgt.
		low, end := strings.ToLower(raw), -1
		for i := 0; i < len(low); {
			j := strings.Index(low[i:], ".exe")
			if j < 0 {
				break
			}
			i += j + 4
			if i == len(low) || low[i] == ' ' {
				end = i
				break
			}
		}
		if end < 0 || len(low) != len(raw) {
			return c, nil, errors.New("keine EXE-Datei erkennbar")
		}
		c = Command{Exe: raw[:end], Args: strings.TrimSpace(raw[end:])}
	}
	if !localPath(c.Exe) || !strings.HasSuffix(strings.ToLower(c.Exe), ".exe") {
		return c, nil, errors.New("kein vollständiger Pfad zu einer EXE-Datei auf diesem PC")
	}
	parts := strings.Split(strings.ToLower(c.Exe), `\`)
	if parts[1] == "windows" || hosts[strings.TrimSuffix(parts[len(parts)-1], ".exe")] {
		return c, nil, errors.New("der Befehl startet ein Hilfsprogramm von Windows oder einen Interpreter, nicht den Deinstaller selbst")
	}
	paths = []string{c.Exe}
	for _, p := range rePath.FindAllString(c.Args, -1) {
		p = strings.TrimRight(p, " ")
		// Mehrere Pfade oder Schalter hinter einem Pfad ohne
		// Anführungszeichen lassen sich nicht sicher trennen.
		if !localPath(p) || strings.ContainsAny(p, "/") || strings.Contains(p, " -") {
			return c, nil, errors.New("Pfad in den Schaltern nicht prüfbar")
		}
		paths = append(paths, strings.TrimRight(p, `\`))
	}
	return c, paths, nil
}

// localPath meldet einen vollständigen, schlichten Pfad auf einem Laufwerk
// dieses PCs, unter der Wurzel.
func localPath(p string) bool {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || (p[0]|0x20) < 'a' || (p[0]|0x20) > 'z' || strings.ContainsAny(p, "%*?<>|\"/") || strings.Contains(p[2:], ":") {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(p[3:], `\`), `\`) {
		if part == "" || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false // auch „.“ und „..“
		}
	}
	return true
}

// Remove entfernt das Programm zu entry (E40). Erfolg heißt: Der Eintrag ist
// aus der Registry verschwunden. Es gibt einen Versuch und keinen Neustart.
func (s *Software) Remove(ctx context.Context, entry string) (protocol.SoftwareRemoveData, error) {
	d := protocol.SoftwareRemoveData{Entry: entry}
	e, found, err := s.Reg.Get(entry)
	if err != nil {
		return d, fmt.Errorf("Eintrag lesen: %w", err)
	}
	if !found {
		d.Removed = true // der gewünschte Zustand besteht schon
		return d, nil
	}
	d.Name, d.Version = protocol.CleanField(e.Name), protocol.CleanField(e.Version)
	c, reason, err := s.plan(e)
	if reason != protocol.RemovalOK {
		d.Reason = reason
		nr := &ErrNotRemovable{Reason: reason}
		if err != nil {
			nr.Detail = err.Error()
		}
		return d, nr
	}
	s.log().Info("Programm wird entfernt", "eintrag", entry, "name", d.Name, "datei", c.Exe)
	p, err := s.Start(c)
	if err != nil {
		return d, fmt.Errorf("Deinstaller starten: %w", err)
	}
	defer p.Close()
	limit := time.NewTimer(or(s.RemoveLimit, DefaultRemoveLimit))
	defer limit.Stop()
	tick := time.NewTicker(or(s.Poll, defaultPoll))
	defer tick.Stop()
	var goneAt time.Time
	for {
		// Manche Deinstaller starten sich selbst als Kopie und kehren sofort
		// zurück. Fertig ist deshalb erst, wer keinen Prozess mehr hat.
		code, exited := p.Exited()
		if exited {
			d.ExitCode = code
			d.RebootRequired = code == 3010 || code == 1641
		}
		empty := exited && p.Empty()
		_, still, gerr := s.Reg.Get(entry)
		if gerr == nil && !still {
			d.Removed = true
			if goneAt.IsZero() {
				goneAt = time.Now()
			}
			// Ein Deinstaller darf danach noch aufräumen, aber nicht ewig ein
			// Fenster offen halten, das unter SYSTEM niemand sieht.
			settle := or(s.Settle, DefaultSettle)
			if !exited {
				settle *= 5
			}
			if empty || time.Since(goneAt) >= settle {
				return d, nil
			}
		}
		if empty {
			return d, gerr
		}
		select {
		case <-ctx.Done():
			return d, ctx.Err()
		case <-limit.C:
			if d.Removed {
				return d, nil
			}
			return d, ErrTimeout
		case <-tick.C:
		}
	}
}

// ErrTimeout: Der Deinstaller lief über das Zeitlimit und wurde beendet.
var ErrTimeout = errors.New("Zeitlimit überschritten, der Deinstaller wurde beendet")
