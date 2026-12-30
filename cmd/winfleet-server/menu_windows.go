package main

// Konsolenmenü und Einrichtungsassistent unter Windows (E31, H4). Ein
// Doppelklick auf winfleet-server.exe startet das Menü; ohne Dienst startet
// der Assistent. Die Befehle auf der Kommandozeile bleiben für Versierte.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Schlotti73/WinFleet/internal/about"
	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// menuActor steht im Audit-Log für Aktionen aus dem Menü.
func menuActor() string {
	u := os.Getenv("USERNAME")
	if u == "" {
		return "konsole"
	}
	return "konsole:" + u
}

// menuCmd ist der Einstieg des Menüs.
func menuCmd(args []string) error {
	c := console.Std()
	if !console.IsAdmin() {
		c.Printf("%s\n", txtNeedAdmin)
		if err := console.Elevate(append([]string{"menu"}, args...)); err != nil {
			c.Printf("Start mit Administratorrechten gescheitert: %v\n", err)
			c.Pause()
		}
		return nil
	}
	o, ok, err := installedService()
	if err != nil {
		c.Printf("FEHLER: %v\n", err)
		c.Pause()
		return nil
	}
	if !ok {
		if err := wizard(c); err != nil && !errors.Is(err, console.ErrAbort) {
			c.Printf("\nFEHLER: %v\nDie Einrichtung ist nicht fertig. Das Fenster bitte nicht schließen, sondern den Text oben lesen; danach das Programm erneut starten.\n", err)
			c.Pause()
			return nil
		}
		if o, ok, err = installedService(); err != nil || !ok {
			c.Pause()
			return nil
		}
		// Das Menü gleich aus der eingerichteten Programmdatei zeigen: Diese
		// hier liegt im Paketordner, könnte keine Updates übernehmen und
		// warnte deshalb direkt nach der Einrichtung (foreignBinary).
		if svc, foreign := foreignBinary(); foreign && runChild(svc, "menu") == nil {
			return nil
		}
	}
	serverMenu(c, o).Run()
	return nil
}

// serviceDataDir ist der Datenordner des eingerichteten Dienstes, sonst leer
// (kein Dienst oder keine Administratorrechte).
func serviceDataDir() string {
	o, ok, err := installedService()
	if err != nil || !ok {
		return ""
	}
	return o.data
}

// installedService liest die Optionen des eingerichteten Dienstes.
func installedService() (serveOpts, bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return serveOpts{}, false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return serveOpts{}, false, nil
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return serveOpts{}, false, err
	}
	args, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil {
		return serveOpts{}, false, err
	}
	o := parseServiceArgs(args)
	if o.data == "" {
		return o, false, errors.New("Datenordner des Dienstes nicht lesbar")
	}
	return o, true, nil
}

func serverMenu(c *console.IO, o serveOpts) *console.Menu {
	data := o.data
	ctx := context.Background()
	hasUpdate := func() bool {
		st, err := update.LoadStatus(data)
		return err == nil && st.Available != nil && release.Compare(st.Available.Version, Version) > 0
	}
	ask := func(q string) bool { return c.Confirm(q) }
	return &console.Menu{
		IO:   c,
		Exit: txtMenuExit,
		Header: func() string {
			running, _ := serviceRunning()
			state := "Dienst läuft"
			if !running {
				state = "Dienst GESTOPPT"
			}
			pcs := ""
			if st, err := openStore(data); err == nil {
				if list, err := st.ListAgents(ctx); err == nil {
					pcs = fmt.Sprintf(" · %d PCs", len(list))
				}
				st.Close()
			}
			ver := Version
			svc, foreign := foreignBinary()
			if foreign {
				// Die Version des Dienstes steht in seiner Bereitmeldung.
				if r, err := update.LoadReady(data); err == nil && r.Version != "" {
					ver = r.Version
				} else {
					ver = "?"
				}
			}
			h := fmt.Sprintf("%s · Server %s · %s%s\nWebinterface: %s", txtMenuTitle, ver, state, pcs, webURL(firstName(o), o.webAddr))
			if foreign {
				h += fmt.Sprintf("\n"+txtForeignBinary, Version, svc)
			}
			if st, err := update.LoadStatus(data); err == nil && st.Available != nil && release.Compare(st.Available.Version, Version) > 0 {
				h += fmt.Sprintf("\nUpdate verfügbar: WinFleet %s (Punkt 1)", st.Available.Version)
			}
			return h
		},
		Items: []console.Item{
			{Group: txtGrpUpdate, Label: txtUpdInstall, Hidden: func() bool { return !hasUpdate() }, Run: func() error {
				return installUpdate(ctx, data, nil, "", cliActorMenu(), os.Stdout, ask)
			}},
			{Group: txtGrpUpdate, Label: txtUpdSearch, Run: func() error {
				if err := ownBinary(); err != nil {
					return err
				}
				cfg, err := updateConfig(data)
				if err != nil {
					return err
				}
				c.Printf("Suche im Kanal „%s“ unter %s …\n", cfg.Channel, cfg.Source)
				st, err := newChecker(data).Check(ctx, cfg)
				printStatus(os.Stdout, st, cfg)
				return err
			}},
			{Group: txtGrpUpdate, Label: txtUpdFile, Run: func() error {
				p, err := askPath(c, txtDragZip)
				if err != nil {
					return err
				}
				return installUpdate(ctx, data, nil, p, cliActorMenu(), os.Stdout, ask)
			}},
			{Group: txtGrpUpdate, Label: txtUpdPrev, Hidden: func() bool { p, _ := update.LoadPrev(data); return p == nil }, Run: func() error {
				return rollbackUpdate(data, cliActorMenu(), os.Stdout, ask)
			}},
			{Group: txtGrpAccount, Label: txtInvite, Run: func() error {
				c.Printf("Der Link legt ein neues Konto mit vollen Rechten an, ist einmal gültig und läuft nach 24 Stunden ab.\nIhn nur der Person geben, die das Konto bekommt.\n\n")
				return invite([]string{"-data", data, "-url", webURL(firstName(o), o.webAddr)})
			}},
			{Group: txtGrpAccount, Label: txtUserLock, Run: func() error { return menuUserLock(c, data) }},
			{Group: txtGrpBackup, Label: txtBakSetup, Run: func() error { return menuBackupSetup(c, data, nil) }},
			{Group: txtGrpBackup, Label: txtBakNow, Run: func() error { return menuBackupNow(c, data) }},
			{Group: txtGrpBackup, Label: txtBakRestore, Run: func() error { return menuRestore(c, data) }},
			{Group: txtGrpRun, Label: txtHealth, Run: func() error {
				running, _ := serviceRunning()
				c.Printf("%s", healthReport(ctx, data, o, running, time.Now()))
				return nil
			}},
			{Group: txtGrpRun, Label: txtDiag, Run: func() error { return menuDiag(c, o) }},
			{Group: txtGrpRun, Label: txtLog, Run: func() error {
				return exec.Command("notepad.exe", serviceLog(data)).Start()
			}},
			{Group: txtGrpRun, Label: txtAddr, Run: func() error { return menuAddresses(c, o) }},
			{Group: txtGrpRun, Label: txtSignServer, Run: func() error { return signOnServer(c, data) }},
			{Group: txtGrpRun, Label: txtAbout, Run: func() error { c.Printf("%s", aboutText()); return nil }},
		},
	}
}

func cliActorMenu() store.Actor { return store.Actor{User: menuActor()} }

// askPath fragt nach einem Pfad; Anführungszeichen vom Hineinziehen fallen
// weg.
func askPath(c *console.IO, prompt string) (string, error) {
	s, err := c.Line(prompt + ":\n> ")
	if err != nil {
		return "", err
	}
	s = strings.Trim(strings.TrimSpace(s), `"'`)
	if s == "" {
		return "", console.ErrAbort
	}
	return s, nil
}

func menuUserLock(c *console.IO, data string) error {
	if err := userCmd([]string{"list", "-data", data}); err != nil {
		return err
	}
	name, err := c.Line("\nName des Kontos (leer = abbrechen): ")
	if err != nil || name == "" {
		return console.ErrAbort
	}
	i, err := c.Choose("Was tun", []string{"sperren (alle Sitzungen enden sofort)", "entsperren"})
	if err != nil {
		return err
	}
	if i == 1 {
		return userCmd([]string{"enable", "-data", data, name})
	}
	reason, _ := c.Line("Grund (steht im Audit-Log): ")
	args := []string{"disable", "-data", data, name}
	if reason != "" {
		args = append(args, strings.Fields(reason)...)
	}
	return userCmd(args)
}

// menuBackupSetup richtet Passphrase und Ziel der täglichen Sicherung ein.
// used ist die Passphrase einer eben wiederhergestellten Sicherung, sonst nil.
func menuBackupSetup(c *console.IO, data string, used []byte) error {
	c.Printf("Die Sicherung des Servers (.wfbak) enthält CA, Schlüssel und Datenbank, verschlüsselt mit einer Passphrase.\nOhne Passphrase lässt sie sich nicht wiederherstellen: zusätzlich im Passwortmanager ablegen.\n\n")
	if _, err := os.Stat(filepath.Join(data, passFile)); err == nil {
		if c.Confirm("Eine Passphrase ist schon gespeichert. Neue festlegen?") {
			if err := backupPassCmd([]string{"-data", data}); err != nil {
				return err
			}
		}
	} else if used != nil && c.Confirm("Dieselbe Passphrase wie für die eben wiederhergestellte Sicherung verwenden?") {
		if err := savePassphrase(data, used); err != nil {
			return err
		}
	} else if err := backupPassCmd([]string{"-data", data}); err != nil {
		return err
	}
	sched, _ := backuprepo.LoadSchedule(data)
	c.Printf("\nDie tägliche Sicherung gehört auf einen anderen Datenträger als den Datenordner, am besten eine Freigabe (\\\\nas\\winfleet).\n")
	dir, err := c.Ask("Ordner für die tägliche Sicherung", sched.WfbakDir)
	if err != nil || dir == "" {
		return console.ErrAbort
	}
	return scheduleCmd([]string{"-data", data, "-dir", strings.Trim(dir, `"`)})
}

func menuBackupNow(c *console.IO, data string) error {
	sched, _ := backuprepo.LoadSchedule(data)
	dir, err := c.Ask("Ordner für die Sicherung", sched.WfbakDir)
	if err != nil || dir == "" {
		return console.ErrAbort
	}
	out := filepath.Join(strings.Trim(dir, `"`), "winfleet-"+time.Now().Format("20060102-150405")+".wfbak")
	return backupCmd([]string{"-data", data, "-out", out})
}

// menuRestore ersetzt den Datenordner durch eine Sicherung. Der alte Ordner
// bleibt daneben liegen.
func menuRestore(c *console.IO, data string) error {
	c.Printf("Die Wiederherstellung ersetzt den ganzen Datenordner (CA, Konten, PCs, Verlauf) durch den Stand der Sicherung.\nDer jetzige Ordner bleibt umbenannt daneben liegen. Der Dienst ist dabei kurz gestoppt.\n\n")
	in, err := askPath(c, "Pfad zur Sicherung (.wfbak, auch hineinziehen)")
	if err != nil {
		return err
	}
	if _, err := os.Stat(in); err != nil {
		return err
	}
	if !c.Word("Zum Fortfahren WIEDERHERSTELLEN eingeben:", "WIEDERHERSTELLEN") {
		return console.ErrAbort
	}
	// Vor dem Stoppen: Ein Tippfehler soll den Dienst nicht anhalten.
	pass, _, err := openBackup(c, in, func() ([]byte, error) { return promptPassphrase(false) })
	if err != nil {
		return err
	}
	log := menuLog()
	if err := stopService(log); err != nil {
		return fmt.Errorf("Dienst stoppen: %w", err)
	}
	old := data + ".vor-wiederherstellung-" + time.Now().Format("20060102-150405")
	if err := os.Rename(data, old); err != nil {
		startService(log)
		return fmt.Errorf("Datenordner umbenennen: %w", err)
	}
	if err := restoreData(data, in, pass); err != nil {
		os.RemoveAll(data)
		if rerr := os.Rename(old, data); rerr != nil {
			return fmt.Errorf("%v; alter Ordner liegt unter %s: %v", err, old, rerr)
		}
		startService(log)
		return err
	}
	if err := startService(log); err != nil {
		return err
	}
	c.Printf("\nWiederhergestellt. Der vorige Ordner liegt unter %s und kann gelöscht werden, wenn alles läuft.\n", old)
	if c.Confirm("\n" + txtBakAgain) {
		return menuBackupSetup(c, data, pass)
	}
	return nil
}

func menuDiag(c *console.IO, o serveOpts) error {
	running, _ := serviceRunning()
	files := diagFiles(o.data, healthReport(context.Background(), o.data, o, running, time.Now()), time.Now())
	c.Printf("Das Diagnosepaket enthält:\n")
	for _, n := range []string{"zustand.txt", "server.log", "update.log"} {
		if b, ok := files[n]; ok {
			c.Printf("  %-12s %7d Byte\n", n, len(b))
		}
	}
	c.Printf("\nNicht enthalten: Datenbank, Schlüssel, Passphrasen, Tokens (in den Logs durch <entfernt> ersetzt).\n\n--- zustand.txt ---\n%s--- Ende ---\n\n", files["zustand.txt"])
	if !c.Confirm("Paket auf dem Desktop speichern?") {
		return console.ErrAbort
	}
	desk, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
	if err != nil {
		return err
	}
	p := filepath.Join(desk, "WinFleet-Diagnose-"+time.Now().Format("20060102-150405")+".zip")
	if err := writeDiag(p, files); err != nil {
		return err
	}
	c.Printf("Gespeichert: %s\nVor dem Senden ruhig hineinsehen.\n", p)
	return nil
}

func menuAddresses(c *console.IO, o serveOpts) error {
	k, err := loadCA(o.data)
	if err != nil {
		return err
	}
	first := firstName(o)
	c.Printf("Namen im Zertifikat:  %s\nAdresse für PCs:      %s\nWebinterface:         %s\nFingerabdruck der CA: %s\n\n",
		o.names, webURL(first, o.addr), webURL(first, o.webAddr), k.Fingerprint())
	c.Printf("Damit der Browser auf einem Admin-PC nicht warnt, dort das CA-Zertifikat als vertrauenswürdige\nStammzertifizierungsstelle eintragen. Nur auf Admin-PCs: Diese CA kann Zertifikate für beliebige Namen ausstellen.\n\n")
	if c.Confirm("CA-Zertifikat als winfleet-ca.cer auf den Desktop legen?") {
		desk, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
		if err != nil {
			return err
		}
		dst := filepath.Join(desk, "winfleet-ca.cer")
		if err := update.CopyFile(filepath.Join(o.data, "ca", "ca.pem"), dst); err != nil {
			return err
		}
		c.Printf("Gespeichert: %s\nAuf dem Admin-PC doppelklicken, „Zertifikat installieren“, „Lokaler Computer“,\n„Vertrauenswürdige Stammzertifizierungsstellen“.\n", dst)
	}
	return nil
}

// menuLog zeigt die Schritte des Dienstes im Fenster.
func menuLog() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stdout, nil)) }

// --- Einrichtungsassistent ---------------------------------------------

func wizard(c *console.IO) error {
	c.Printf("%s\n\n%s\n\nDer Assistent richtet diesen Rechner als WinFleet-Server ein:\n"+
		"  1. Programm nach C:\\Program Files\\WinFleet kopieren, Verknüpfung „WinFleet-Verwaltung“ im Startmenü\n"+
		"  2. Namen des Servers festlegen\n"+
		"  3. Firewall für die Ports 8443 (PCs) und 8444 (Webinterface) öffnen\n"+
		"  4. Dienst einrichten und starten\n"+
		"  5. Ergebnis mit Adresse und Einrichtungslink als WinFleet-Einrichtung.txt auf den Desktop legen\n\n",
		txtNoService, about.Tagline)
	if err := acceptLicense(c); err != nil {
		return err
	}
	accepted := time.Now()
	if !c.Confirm("\nJetzt einrichten?") {
		return console.ErrAbort
	}
	for _, port := range []string{"8443", "8444"} {
		l, err := net.Listen("tcp", ":"+port)
		if err != nil {
			return fmt.Errorf("Port %s ist belegt; ein anderes Programm nutzt ihn schon (%v)", port, err)
		}
		l.Close()
	}
	mode, err := c.Choose("Wie einrichten", []string{"Neuen Server einrichten", "Server aus einer Sicherung (.wfbak) eines früheren Servers wiederherstellen"})
	if err != nil {
		return err
	}
	restoreFrom := ""
	var pass []byte
	var old []string
	if mode == 1 {
		if restoreFrom, err = askPath(c, "Pfad zur Sicherung (.wfbak, auch hineinziehen)"); err != nil {
			return err
		}
		if _, err := emptyDataDir(filepath.Join(os.Getenv("ProgramData"), "WinFleet", "data")); err != nil {
			return err
		}
		if pass, old, err = openBackup(c, restoreFrom, func() ([]byte, error) { return promptPassphrase(false) }); err != nil {
			return err
		}
	}

	host, _ := os.Hostname()
	names := suggestNames(host, machineDomain(), localIPv4())
	if len(old) > 0 {
		names = namesAfterMove(old, host, localIPv4())
	}
	c.Printf("\nUnter diesen Namen erreichen PCs und Admins den Server. Der ERSTE Name ist wichtig: Die PCs merken\n" +
		"ihn sich dauerhaft. Am besten ein eigener Name (Alias) wie winfleet.firma.lan, den die IT im DNS auf\n" +
		"diesen Rechner zeigen lässt; zieht der Server später um, zeigt nur der Alias woandershin.\n" +
		"Ohne Alias den Rechnernamen nehmen. IP-Adressen dürfen dabei sein, aber nicht als erster Name.\n\n")
	if len(old) > 0 {
		c.Printf("Aus der Sicherung: Der alte Server hieß zuerst „%s“. Unter diesem Namen suchen ihn die PCs. Er muss\n"+
			"erhalten bleiben und im Netz (DNS) auf diesen Rechner zeigen.\n\n", old[0])
	}
	var list []string
	for {
		s, err := c.Ask("Namen, durch Komma getrennt", strings.Join(names, ","))
		if err != nil {
			return err
		}
		if list, err = checkNames(s); err != nil {
			c.Printf("%v\n", err)
			continue
		}
		if len(old) > 0 && !contains(list, old[0]) && !c.Confirm(fmt.Sprintf("„%s“ fehlt. PCs, die den Server unter diesem Namen kennen, finden ihn dann nicht mehr. Wirklich weglassen?", old[0])) {
			continue
		}
		if net.ParseIP(list[0]) != nil && !c.Confirm("Der erste Name ist eine IP-Adresse. Wirklich so?") {
			continue
		}
		break
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	progDir := filepath.Join(os.Getenv("ProgramFiles"), "WinFleet")
	exe := filepath.Join(progDir, "winfleet-server.exe")
	data := filepath.Join(os.Getenv("ProgramData"), "WinFleet", "data")
	c.Printf("\n1. Programm nach %s\n", progDir)
	if err := os.MkdirAll(progDir, 0o755); err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(exe)) {
		if err := update.CopyFile(self, exe); err != nil {
			return err
		}
		if n := filepath.Join(filepath.Dir(self), release.NoticesFile); fileExists(n) {
			update.CopyFile(n, filepath.Join(progDir, release.NoticesFile))
		}
	}
	if err := writeLicense(progDir); err != nil {
		return err
	}
	if err := shortcut(exe); err != nil {
		c.Printf("   Verknüpfung im Startmenü gescheitert (%v); das Menü startet auch per Doppelklick auf %s.\n", err, exe)
	} else {
		c.Printf("   Verknüpfung „WinFleet-Verwaltung“ im Startmenü angelegt.\n")
	}

	if restoreFrom != "" {
		c.Printf("\n   Sicherung wiederherstellen nach %s\n", data)
		if err := restoreData(data, restoreFrom, pass); err != nil {
			return err
		}
	}

	c.Printf("\n2. Firewall\n")
	for _, r := range []struct{ name, port string }{{"WinFleet Agents", "8443"}, {"WinFleet Webinterface", "8444"}} {
		if exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name="+r.name).Run() == nil {
			c.Printf("   Regel „%s“ gibt es schon.\n", r.name)
			continue
		}
		if out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+r.name, "dir=in", "action=allow",
			"protocol=TCP", "localport="+r.port).CombinedOutput(); err != nil {
			return fmt.Errorf("Firewall-Regel %s: %v %s", r.name, err, bytes.TrimSpace(out))
		}
		c.Printf("   Regel „%s“ (TCP %s) angelegt.\n", r.name, r.port)
	}

	c.Printf("\n3. Dienst\n")
	start := time.Now()
	if err := runChild(exe, "install", "-data", data, "-names", strings.Join(list, ",")); err != nil {
		return err
	}
	c.Printf("   Warte auf den Server …\n")
	if err := waitStarted(data, start, 90*time.Second); err != nil {
		return fmt.Errorf("%w (Log: %s)", err, serviceLog(data))
	}

	o := serveOpts{data: data, addr: ":8443", webAddr: ":8444", names: strings.Join(list, ",")}
	fp, _ := exec.Command(exe, "fingerprint", "-data", data).Output()
	link := ""
	if st, err := openStore(data); err == nil {
		n, _ := st.CountUsers(context.Background())
		st.Close()
		if n == 0 {
			out, err := exec.Command(exe, "invite", "-data", data, "-url", webURL(list[0], o.webAddr)).Output()
			if err != nil {
				return fmt.Errorf("Einrichtungslink: %w", err)
			}
			link = strings.TrimSpace(string(out))
		}
	}

	c.Printf("\n4. Ergebnis\n")
	text := setupText(o, strings.TrimSpace(string(fp)), link) +
		fmt.Sprintf("\nLizenz EUPL 1.2 angenommen am %s (Text: LICENSE.txt im Programmordner)\n", accepted.Format("02.01.2006 15:04"))
	desk, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
	if err == nil {
		p := filepath.Join(desk, "WinFleet-Einrichtung.txt")
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(text, "\n", "\r\n")), 0o600); err == nil {
			c.Printf("   Gespeichert: %s\n", p)
		}
	}
	c.Printf("\n%s\n", text)

	if v := packageRelease(filepath.Dir(self)); v != "" && c.Confirm(fmt.Sprintf("Neben dem Programm liegt Agent %s aus dem Paket. Importieren und freigeben, damit die Token-Seite das Setup anbietet?", v)) {
		if err := runChild(exe, "release", "import", "-data", data, filepath.Dir(self)); err != nil {
			c.Printf("Import gescheitert: %v\n", err)
		} else if err := runChild(exe, "release", "approve", "-data", data, v); err != nil {
			c.Printf("Freigabe gescheitert: %v\n", err)
		}
	}
	if c.Confirm("\nCA-Zertifikat für die Admin-PCs auf den Desktop legen?") {
		if err := menuAddresses(c, o); err != nil {
			c.Printf("%v\n", err)
		}
	}
	ask := "Jetzt die Sicherung des Servers einrichten (empfohlen)?"
	if restoreFrom != "" {
		ask = txtBakAgain
	}
	if c.Confirm("\n" + ask) {
		if err := menuBackupSetup(c, data, pass); err != nil {
			c.Printf("%v\n", err)
		}
	}
	if link != "" && c.Confirm("\nEinrichtungslink jetzt im Browser öffnen? (Der Browser warnt beim ersten Mal vor dem Zertifikat.)") {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", link).Start()
	}
	c.Printf("\nFertig. Es folgt das Menü der Verwaltung; später über „WinFleet-Verwaltung“ im Startmenü.\n")
	c.Pause()
	return nil
}

// setupText ist der Inhalt von WinFleet-Einrichtung.txt.
func setupText(o serveOpts, fingerprint, link string) string {
	first := firstName(o)
	var b strings.Builder
	fmt.Fprintf(&b, "WinFleet-Server %s, eingerichtet %s\n\n", Version, time.Now().Format("02.01.2006 15:04"))
	fmt.Fprintf(&b, "Webinterface:         %s\nAdresse für PCs:      %s\nFingerabdruck der CA: %s\nNamen:                %s\nDatenordner:          %s\n\n",
		webURL(first, o.webAddr), webURL(first, o.addr), fingerprint, o.names, o.data)
	if link != "" {
		fmt.Fprintf(&b, "Erstes Konto, einmaliger Link (24 Stunden gültig):\n%s\n\n", link)
		b.WriteString("Den Link auf dem Admin-PC öffnen, Name und Passwort festlegen, den QR-Code mit einer\nAuthenticator-App scannen und die Wiederherstellungscodes sicher aufbewahren.\nDiese Datei danach löschen: Der Link ist wie ein Passwort.\n\n")
	}
	b.WriteString("Weiter: Im Webinterface unter Beitritts-Tokens das Setup laden und den ersten PC aufnehmen.\nVerwaltung des Servers: „WinFleet-Verwaltung“ im Startmenü.\n")
	return b.String()
}

// waitStarted wartet auf die Bereitmeldung des neuen Dienstes.
func waitStarted(data string, since time.Time, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(update.ReadyFile(data)); err == nil && fi.ModTime().After(since.Add(-time.Second)) {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("der Dienst hat sich nicht bereit gemeldet")
}

// runChild startet das Programm mit Ein- und Ausgabe dieser Konsole. Den
// Grund eines Fehlers hat es dann selbst schon ausgegeben.
func runChild(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("Schritt „%s“ ist gescheitert, der Grund steht direkt darüber", args[0])
	}
	return err
}

// machineDomain liest die DNS-Domäne des Rechners.
func machineDomain() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	for _, v := range []string{"Domain", "NV Domain"} {
		if s, _, err := k.GetStringValue(v); err == nil && s != "" {
			return strings.ToLower(s)
		}
	}
	return ""
}

// shortcut legt „WinFleet-Verwaltung“ im Startmenü für alle Nutzer an. Das
// Menü fordert die Administratorrechte selbst an.
func shortcut(exe string) error {
	lnk, err := shortcutPath()
	if err != nil {
		return err
	}
	return writeShortcut(context.Background(), lnk, exe)
}

func shortcutPath() (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "WinFleet-Verwaltung.lnk"), nil
}

// ensureShortcut legt lnk nur an, wenn es die Datei nicht gibt. Ein
// vorhandener Eintrag bleibt, wie er ist.
func ensureShortcut(ctx context.Context, lnk, exe string) (created bool, err error) {
	if _, err := os.Lstat(lnk); !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := writeShortcut(ctx, lnk, exe); err != nil {
		return false, err
	}
	return true, nil
}

func writeShortcut(ctx context.Context, lnk, exe string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	script := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + q(lnk) + ");$s.TargetPath=" + q(exe) +
		";$s.Arguments='menu';$s.WorkingDirectory=" + q(filepath.Dir(exe)) + ";$s.Description='WinFleet-Server verwalten';$s.Save()"
	out, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v %s", err, bytes.TrimSpace(out))
	}
	return nil
}
