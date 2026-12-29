package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/server/notify"
)

// notifyCmd: winfleet-server notify-mail -server name:port -from … -to …
// [-user …] [-security starttls|tls|none] [-link https://…]
// [-password-file datei] | test | off. Ohne Argumente zeigt es Einrichtung
// und offene Probleme (I15).
func notifyCmd(args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, rest := args[0], args[1:]
		switch sub {
		case "test":
			return notifyTestCmd(rest)
		case "off":
			return notifyOffCmd(rest)
		}
		return fmt.Errorf("notify-mail %s: unbekannt, erwartet test oder off", sub)
	}
	fs := flag.NewFlagSet("notify-mail", flag.ExitOnError)
	data := dataFlag(fs)
	server := fs.String("server", "", "Mailserver als name:port, etwa smtp.example.de:587")
	security := fs.String("security", "", "starttls, tls oder none (Vorgabe: tls bei Port 465, sonst starttls)")
	user := fs.String("user", "", "Anmeldename am Mailserver, leer ohne Anmeldung")
	from := fs.String("from", "", "Absender")
	to := fs.String("to", "", "Empfänger, mehrere durch Komma getrennt")
	link := fs.String("link", "", "Adresse des Webinterface in der Mail (Vorgabe: die des Dienstes)")
	passFile := fs.String("password-file", "", "Datei mit dem Passwort; sonst Eingabe im Terminal")
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	if fs.NFlag() == 0 || (fs.NFlag() == 1 && isFlagSet(fs, "data")) {
		return showNotify(*data)
	}
	c := notify.Config{Server: *server, Security: *security, User: *user, From: *from, Link: strings.TrimRight(*link, "/")}
	if c.Security == "" {
		c.Security = notify.DefaultSecurity(c.Server)
	}
	for _, t := range strings.Split(*to, ",") {
		if t = strings.TrimSpace(t); t != "" {
			c.To = append(c.To, t)
		}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	var pass []byte
	if c.User != "" {
		old, oerr := notify.LoadConfig(*data)
		keep := oerr == nil && old.User == c.User && fileExists(notifyPassPath(*data))
		switch {
		case *passFile != "":
			b, err := os.ReadFile(*passFile)
			if err != nil {
				return err
			}
			pass = bytes.TrimRight(b, "\r\n")
		case term.IsTerminal(int(os.Stdin.Fd())):
			prompt := "Passwort am Mailserver: "
			if keep {
				prompt = "Passwort am Mailserver (leer: bisheriges behalten): "
			}
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return err
			}
			pass = b
		case !keep:
			return errors.New("kein Passwort: -password-file angeben oder im Terminal aufrufen")
		}
		if len(pass) == 0 {
			if !keep {
				return errors.New("Passwort leer")
			}
			pass = nil // bisheriges bleibt
		}
	}
	if err := notify.SaveConfig(*data, c, pass); err != nil {
		return err
	}
	detail := fmt.Sprintf("Server %s (%s), Absender %s, Empfänger %s", c.Server, c.Security, c.From, strings.Join(c.To, ", "))
	if c.User != "" {
		detail += ", Anmeldung als " + c.User
	}
	if err := record(*data, "notify-mail.set", c.Server, detail); err != nil {
		return err
	}
	fmt.Println("Gespeichert. Der Dienst übernimmt es ohne Neustart. Probe: winfleet-server notify-mail test")
	return nil
}

func isFlagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func notifyPassPath(data string) string {
	return filepath.Join(data, filepath.FromSlash(notify.PassFile))
}

// notifyTestCmd: notify-mail test schickt sofort eine Probe.
func notifyTestCmd(args []string) error {
	fs := flag.NewFlagSet("notify-mail test", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	c, err := notify.LoadConfig(*data)
	if err != nil {
		return err
	}
	pass, err := notify.LoadPass(*data, c)
	if err != nil {
		return err
	}
	link := c.Link
	if link == "" {
		host, _ := os.Hostname()
		link = webURL(host, ":8444")
	}
	m := notify.Mail{
		Subject: "WinFleet: Probe der Benachrichtigung",
		Body: "Die Mail-Benachrichtigung von WinFleet ist eingerichtet.\n\n" +
			"Künftig kommt eine Mail je neuem Problem der Datensicherung und eine, wenn es behoben ist.\n\n" + link + "\n",
	}
	now := time.Now()
	err = notify.Send(context.Background(), c, pass, m, now)
	detail := "Probe an " + strings.Join(c.To, ", ")
	if err != nil {
		detail += " fehlgeschlagen: " + err.Error()
	}
	if rerr := record(*data, "notify-mail.test", c.Server, detail); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	fmt.Println("Gesendet an " + strings.Join(c.To, ", ") + ".")
	return nil
}

// notifyOffCmd: notify-mail off löscht Einrichtung, Passwort und Stand.
func notifyOffCmd(args []string) error {
	fs := flag.NewFlagSet("notify-mail off", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	if err := notify.Remove(*data); err != nil {
		return err
	}
	if err := record(*data, "notify-mail.off", "", "Mail-Benachrichtigung abgeschaltet"); err != nil {
		return err
	}
	fmt.Println("Mail-Benachrichtigung abgeschaltet.")
	return nil
}

func showNotify(data string) error {
	c, err := notify.LoadConfig(data)
	if errors.Is(err, notify.ErrNotConfigured) {
		fmt.Println("Keine Mail eingerichtet: notify-mail -server name:port -from … -to … [-user …]")
		return nil
	}
	if err != nil {
		return err
	}
	login := "ohne Anmeldung"
	if c.User != "" {
		login = "Anmeldung als " + c.User
		if !fileExists(notifyPassPath(data)) {
			login += ", PASSWORT FEHLT"
		}
	}
	link := c.Link
	if link == "" {
		link = "Adresse des Dienstes"
	}
	fmt.Printf("%-14s %s (%s), %s\n", "Mailserver", c.Server, c.Security, login)
	fmt.Printf("%-14s %s\n%-14s %s\n%-14s %s\n", "Absender", c.From, "Empfänger", strings.Join(c.To, ", "), "Link", link)
	st, err := notify.LoadState(data)
	if err != nil {
		return err
	}
	if !st.Failed.IsZero() {
		fmt.Printf("%-14s %s: %s\n", "Letzter Fehler", st.Failed.Local().Format("2006-01-02 15:04"), st.Error)
	}
	if len(st.Problems) == 0 {
		fmt.Printf("%-14s keine\n", "Probleme")
	}
	for _, key := range slices.Sorted(maps.Keys(st.Problems)) {
		e := st.Problems[key]
		mail := "Mail ausstehend"
		switch {
		case e.Resolved:
			mail = "behoben, Mail ausstehend"
		case e.Sent:
			mail = "Mail gesendet"
		}
		pc := ""
		if e.PC != "" {
			pc = " (" + e.PC + ")"
		}
		fmt.Printf("%-14s %s%s, seit %s, %s\n", "Problem", e.Text, pc, e.Since.Local().Format("2006-01-02 15:04"), mail)
	}
	return nil
}
