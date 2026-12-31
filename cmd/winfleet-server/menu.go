package main

// Konsolenmenü und Einrichtungsassistent des Servers (E31, H4): Teile, die
// nicht an Windows hängen. Die Texte stehen hier an einer Stelle (E33).

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/about"
	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/backup"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// Texte des Menüs.
const (
	txtMenuTitle  = "WinFleet-Verwaltung"
	txtMenuExit   = "Beenden"
	txtGrpUpdate  = "Updates"
	txtGrpAccount = "Konten"
	txtGrpBackup  = "Sicherung"
	txtGrpRun     = "Betrieb"

	txtUpdInstall = "Update installieren"
	txtUpdSearch  = "Nach Updates suchen"
	txtUpdFile    = "Update aus Datei übernehmen (Zip vom Stick)"
	txtUpdPrev    = "Vorige Version wiederherstellen"

	// Menü aus einer anderen Datei als der des Dienstes, etwa dem
	// entpackten Setup-Ordner: Version dieses Programms, Datei des Dienstes.
	txtForeignBinary = "ACHTUNG: Dieses Programm (%s) ist nicht das des Dienstes. Updates bitte mit %s."
	txtInvite        = "Admin einladen (auch als Notzugang, wenn niemand mehr hineinkommt)"
	txtUserLock      = "Konto sperren oder entsperren"
	txtBakSetup      = "Sicherung einrichten (Passphrase und tägliche Sicherung)"
	txtBakNow        = "Jetzt sichern"
	txtBakRestore    = "Wiederherstellen aus einer Sicherung"
	txtBakAgain      = "Jetzt die tägliche Sicherung wieder einrichten (empfohlen)? Die Passphrase kam nicht mit; ohne sie sichert der Server nicht."
	txtHealth        = "Zustand prüfen"
	txtDiag          = "Diagnosepaket erstellen (für eine Fehlermeldung)"
	txtLog           = "Log öffnen"
	txtAddr          = "Adressen und CA-Zertifikat"
	txtSignServer    = "Agent-Version hier am Server signieren (nicht empfohlen)"
	txtAbout         = "Über WinFleet"

	txtLicAccept  = "Lizenz annehmen; ich habe die Hinweise gelesen und nutze WinFleet auf eigene Gefahr"
	txtLicShow    = "Ganzen Lizenztext anzeigen (EUPL 1.2)"
	txtLicDecline = "Ablehnen und beenden"

	txtNeedAdmin = "Die Verwaltung braucht Administratorrechte. Bitte die Rückfrage der Benutzerkontensteuerung mit „Ja“ bestätigen."
	txtNoService = "Auf diesem Rechner ist noch kein WinFleet-Server eingerichtet."
	txtDragZip   = "Pfad zur Datei winfleet-<version>.zip (die Datei einfach in dieses Fenster ziehen und Enter drücken)"

	txtSignWarn = `ACHTUNG: Signieren am Server ist nicht empfohlen (E28).

Der Release-Schlüssel entscheidet, welche Programme auf ALLEN PCs als SYSTEM
laufen. Liegt er auch nur kurz auf diesem Server, kann jemand, der den Server
übernommen hat, ihn mitlesen und eigene Versionen an alle PCs verteilen.
Empfohlen ist ein eigener Rechner ohne Netz, der nur zum Signieren dient.

Wer hier trotzdem signiert:
  - Der Schlüssel bleibt nur im Arbeitsspeicher und wird danach gelöscht.
  - Das Audit-Log vermerkt es (release.sign_on_server), und die Version ist
    unter WinFleet-Updates dauerhaft als „am Server signiert“ markiert.
  - Wurde der Server je übernommen, gilt der Schlüssel als verloren: dann
    mit dem Notfallschlüssel auf einen neuen Schlüssel wechseln.`
	txtSignWord = "SERVER-SIGNIEREN"
)

// redactRe findet Tokens (Base64url, mindestens 40 Zeichen), etwa im
// Einrichtungslink. Reine Hex-Werte wie SHA-256 bleiben stehen.
var redactRe = regexp.MustCompile(`[A-Za-z0-9_\-]{40,}`)
var hexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// redact entfernt Geheimnisse aus Logzeilen für das Diagnosepaket.
func redact(s string) string {
	return redactRe.ReplaceAllStringFunc(s, func(m string) string {
		if hexRe.MatchString(m) {
			return m
		}
		return "<entfernt>"
	})
}

// tail liefert die letzten max Byte einer Datei, ab einem Zeilenanfang.
func tail(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := int64(0)
	if fi.Size() > max {
		off = fi.Size() - max
	}
	b := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
		return nil, err
	}
	if off > 0 {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, nil
}

// diagFiles stellt das Diagnosepaket zusammen: Version, Zustand und die
// letzten Logs, ohne Datenbank, ohne Schlüssel, ohne Tokens (E31). state
// ist der Zustandsbericht aus dem Menü.
func diagFiles(data, state string, now time.Time) map[string][]byte {
	files := map[string][]byte{}
	var info strings.Builder
	fmt.Fprintf(&info, "WinFleet-Server %s, %s/%s, erstellt %s\n", Version, runtime.GOOS, runtime.GOARCH, now.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&info, "Datenordner: %s\n\n%s\n", data, state)
	if st, err := update.LoadStatus(data); err == nil {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintf(&info, "\nServer-Update (status.json):\n%s\n", b)
	}
	if s, err := update.LoadSwap(data); err == nil && s != nil {
		b, _ := json.MarshalIndent(s, "", "  ")
		fmt.Fprintf(&info, "\nLetzter Tausch (swap.json):\n%s\n", b)
	}
	fmt.Fprintf(&info, "\nDateien im Datenordner (nur Namen und Größen):\n%s", listing(data))
	files["zustand.txt"] = []byte(redact(info.String()))
	for name, p := range map[string]string{
		"server.log": filepath.Join(data, "log", "server.log"),
		"update.log": filepath.Join(data, "log", "update.log"),
	} {
		if b, err := tail(p, 2<<20); err == nil {
			files[name] = []byte(redact(string(b)))
		}
	}
	return files
}

// listing nennt die obersten zwei Ebenen des Datenordners mit Größen.
func listing(data string) string {
	var lines []string
	filepath.WalkDir(data, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(data, p)
		if rel == "." {
			return nil
		}
		if strings.Count(rel, string(filepath.Separator)) >= 2 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			lines = append(lines, "  "+rel+string(filepath.Separator))
		} else if fi, err := d.Info(); err == nil {
			lines = append(lines, fmt.Sprintf("  %s  %d Byte", rel, fi.Size()))
		}
		return nil
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// writeDiag schreibt die Dateien als Zip.
func writeDiag(path string, files map[string][]byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err == nil {
			_, err = w.Write(files[n])
		}
		if err != nil {
			zw.Close()
			f.Close()
			os.Remove(path)
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// suggestNames schlägt die Namen im Zertifikat vor: zuerst ein Alias
// (winfleet.<domäne>), dann voller Name, Rechnername und IPv4-Adressen.
func suggestNames(host, domain string, ips []string) []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !contains(out, s) {
			out = append(out, s)
		}
	}
	if domain != "" {
		add("winfleet." + domain)
		add(host + "." + domain)
	}
	add(host)
	for _, ip := range ips {
		add(ip)
	}
	return out
}

// oldServerNames liest die Namen des alten Servers aus seinem Zertifikat. Der
// erste ist der, den die PCs sich beim Beitritt gemerkt haben (ca.ServerCert
// trägt ihn als CommonName ein); ohne Zertifikat ist die Liste leer.
func oldServerNames(certPEM []byte) []string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range append([]string{cert.Subject.CommonName}, cert.DNSNames...) {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// namesAfterMove schlägt die Namen nach einem Umzug vor: die des alten
// Servers in ihrer Reihenfolge, dann Rechnername und Adressen des neuen.
// Alte IP-Adressen fallen weg, außer die PCs kennen den Server nur so.
func namesAfterMove(old []string, host string, ips []string) []string {
	out := append([]string{}, old...)
	for _, n := range suggestNames(host, "", ips) {
		if !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// openBackup fragt die Passphrase der Sicherung ab, bis sie stimmt, und
// liefert dazu die Namen des alten Servers. Es ändert nichts.
func openBackup(c *console.IO, in string, prompt func() ([]byte, error)) (pass []byte, old []string, err error) {
	for {
		if pass, err = prompt(); err == nil {
			var cert []byte
			if cert, err = readServerCert(in, pass); err == nil {
				return pass, oldServerNames(cert), nil
			}
			if !errors.Is(err, backup.ErrDecrypt) {
				return nil, nil, err // Datei fehlt oder ist keine Sicherung
			}
			err = backup.ErrDecrypt
		}
		c.Printf("%v\n", err)
		if !c.Confirm("Noch einmal versuchen?") {
			return nil, nil, console.ErrAbort
		}
	}
}

func readServerCert(in string, pass []byte) ([]byte, error) {
	f, err := os.Open(in)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := backup.Decrypt(f, pass)
	if err != nil {
		return nil, err
	}
	return backup.ServerCert(r)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// localIPv4 liefert die IPv4-Adressen der Netzwerkkarten ohne Loopback, ohne
// automatische Adressen (169.254.x.x) und ohne interne Switches.
func localIPv4() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || hostOnly(i.Name) {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, n.IP.String())
		}
	}
	return out
}

// hostOnly erkennt die Switches, die Windows für Hyper-V, WSL und Container
// selbst anlegt: Über sie erreicht kein PC den Server. Ein externer Switch
// heißt auch „vEthernet (…)“, trägt aber die Adresse im LAN und zählt mit.
func hostOnly(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"vethernet (default switch", "vethernet (wsl", "vethernet (nat)"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// checkNames prüft die Eingabe der Namen.
func checkNames(s string) ([]string, error) {
	var out []string
	for _, n := range strings.Split(s, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if net.ParseIP(n) == nil && !validHostname(n) {
			return nil, fmt.Errorf("„%s“ ist kein gültiger Name und keine IP-Adresse", n)
		}
		if !contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mindestens ein Name nötig")
	}
	return out, nil
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func validHostname(s string) bool { return len(s) <= 253 && hostRe.MatchString(s) }

// parseServiceArgs liest die Optionen aus der Befehlszeile des Dienstes.
func parseServiceArgs(args []string) serveOpts {
	o := serveOpts{addr: ":8443", webAddr: ":8444"}
	for i := 0; i+1 < len(args); i++ {
		v := args[i+1]
		switch strings.TrimLeft(args[i], "-") {
		case "data":
			o.data = v
		case "agent-addr":
			o.addr = v
		case "web-addr":
			o.webAddr = v
		case "names":
			o.names = v
		default:
			continue
		}
		i++
	}
	return o
}

// firstName ist der erste Name im Zertifikat, aus dem die Adressen entstehen.
func firstName(o serveOpts) string {
	n, _, _ := strings.Cut(o.names, ",")
	return strings.TrimSpace(n)
}

// packageRelease meldet, ob neben dem Programm ein entpacktes Paket mit
// einem Agent liegt (Angebot im Assistenten), und liefert dessen Version.
func packageRelease(dir string) string {
	m, _ := filepath.Glob(filepath.Join(dir, release.KindAgent+"-*.json"))
	best := ""
	for _, p := range m {
		v := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), release.KindAgent+"-"), ".json")
		if _, err := os.Stat(p + ".sig"); err == nil && (best == "" || release.Compare(v, best) > 0) {
			best = v
		}
	}
	return best
}

// healthReport ist der Zustand für Menü und Diagnosepaket.
func healthReport(ctx context.Context, data string, o serveOpts, running bool, now time.Time) string {
	var b strings.Builder
	state := "läuft"
	if !running {
		state = "GESTOPPT"
	}
	fmt.Fprintf(&b, "Dienst %s: %s\n", serviceName, state)
	for _, p := range []struct{ what, addr string }{{"Agent-Port", o.addr}, {"Webinterface", o.webAddr}} {
		if p.addr == "" {
			continue
		}
		_, port, _ := net.SplitHostPort(p.addr)
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
		if err == nil {
			c.Close()
			fmt.Fprintf(&b, "%s %s: erreichbar\n", p.what, port)
		} else {
			fmt.Fprintf(&b, "%s %s: NICHT erreichbar\n", p.what, port)
		}
	}
	if st, err := openStore(data); err == nil {
		if list, err := st.ListAgents(ctx); err == nil {
			versions := map[string]int{}
			for _, a := range list {
				versions[a.AgentVersion]++
			}
			var vs []string
			for v, n := range versions {
				vs = append(vs, fmt.Sprintf("%s: %d", v, n))
			}
			sort.Strings(vs)
			fmt.Fprintf(&b, "PCs: %d (%s)\n", len(list), strings.Join(vs, ", "))
		}
		if n, err := st.CountUsers(ctx); err == nil {
			fmt.Fprintf(&b, "Konten: %d\n", n)
		}
		st.Close()
	} else {
		fmt.Fprintf(&b, "Datenbank: %v\n", err)
	}
	if st, err := update.LoadStatus(data); err == nil {
		switch {
		case st.Available != nil && release.Compare(st.Available.Version, Version) > 0:
			fmt.Fprintf(&b, "Update: WinFleet %s verfügbar\n", st.Available.Version)
		case st.MissingUpdate(Version) != "":
			fmt.Fprintf(&b, "Update: %s\n", missingText(st.MissingUpdate(Version)))
		case st.Error != "":
			fmt.Fprintf(&b, "Update-Suche: %s\n", st.Error)
		case !st.CheckedAt.IsZero():
			fmt.Fprintf(&b, "Update: aktuell (gesucht %s)\n", st.CheckedAt.Local().Format("2006-01-02 15:04"))
		}
		if st.Warning != "" {
			fmt.Fprintf(&b, "Warnung: %s\n", st.Warning)
		}
	}
	problems := backuprepo.Problems(data, now, func(id string) string { return id })
	if len(problems) == 0 {
		b.WriteString("Datensicherung: keine Befunde\n")
	}
	for _, p := range problems {
		fmt.Fprintf(&b, "Datensicherung: %s\n", p.Text)
	}
	return b.String()
}

// aboutText ist „Über WinFleet“ im Menü.
func aboutText() string {
	return fmt.Sprintf("%s %s\n%s\n\nLizenz: %s\n%s\nQuellcode: %s\nVersionen: %s\n",
		about.Name, Version, about.Tagline, about.License, about.Notices, about.Source, about.Releases)
}

// writeLicense legt Lizenz und Hinweise neben die Programmdatei. Der Text
// kommt aus dem Programm, denn ein Server-Update tauscht nur die .exe.
func writeLicense(dir string) error {
	return os.WriteFile(filepath.Join(dir, release.LicenseFile), []byte(strings.ReplaceAll(about.LicenseText(), "\n", "\r\n")), 0o644)
}

// acceptLicense zeigt die Hinweise zur Nutzung und verlangt die Zustimmung zur
// Lizenz (E32). Alles außer dem ersten Punkt lässt den Rechner unverändert.
func acceptLicense(c *console.IO) error {
	c.Printf("%s\n", about.Hints())
	for {
		i, err := c.Choose("Lizenz", []string{txtLicAccept, txtLicShow, txtLicDecline})
		if err != nil {
			return err
		}
		switch i {
		case 0:
			return nil
		case 1:
			c.Printf("\n%s\n", about.EUPL())
		default:
			return console.ErrAbort
		}
	}
}
