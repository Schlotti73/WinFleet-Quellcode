package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/backup"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/ca"
	"github.com/Schlotti73/WinFleet/internal/server/datadir"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// passFile ist die Passphrase für Sicherungen ohne Eingabe (geplante
// Aufgabe). Sie liegt im geschützten Datenordner und kommt nicht mit in die
// Sicherung.
const passFile = "backup.pass"

// backupCmd: winfleet-server backup -out <datei> [-passphrase-file <pfad>]
func backupCmd(args []string) error {
	flags := flag.NewFlagSet("backup", flag.ExitOnError)
	data := dataFlag(flags)
	out := flags.String("out", "", "Zieldatei, etwa D:\\Sicherung\\winfleet-20261218.wfbak (darf nicht existieren)")
	pf := flags.String("passphrase-file", "", "Datei mit der Passphrase (Standard: backup.pass im Datenordner, sonst Eingabe)")
	flags.Parse(args)
	if *out == "" {
		return errors.New("-out fehlt")
	}
	if err := checkDataDir(*data); err != nil {
		return err
	}
	if err := backuprepo.CheckWfbakTarget(*data, filepath.Dir(*out)); err != nil {
		return err
	}
	pass, err := backupPassphrase(*data, *pf, true)
	if err != nil {
		return err
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	c, err := loadCA(*data)
	if err != nil {
		return err
	}
	ctx := context.Background()
	m, size, err := writeWfbak(ctx, *data, st, *out, pass)
	if err != nil {
		return err
	}
	if err := st.Record(ctx, cliActor, "server.backup", filepath.Base(*out), fmt.Sprintf("%d Dateien, %d Byte", len(m.Files), size), time.Now()); err != nil {
		return err
	}
	fmt.Printf("Sicherung: %s (%d Dateien, %.1f MB)\nCA-Fingerabdruck: %s\n", *out, len(m.Files), float64(size)/(1<<20), c.Fingerprint())
	return nil
}

// writeWfbak schreibt die verschlüsselte Sicherung nach out, prüft sie mit
// derselben Passphrase und benennt sie erst danach um. out darf es nicht
// geben.
func writeWfbak(ctx context.Context, data string, st *store.Store, out string, pass []byte) (backup.Manifest, int64, error) {
	part := out + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return backup.Manifest{}, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(part)
		}
	}()
	if _, err := os.Stat(out); err == nil {
		return backup.Manifest{}, 0, fmt.Errorf("%s gibt es schon", out)
	}
	w, err := backup.Encrypt(f, pass)
	if err != nil {
		return backup.Manifest{}, 0, err
	}
	m, err := backup.Create(ctx, data, st.Backup, Version, w)
	if err != nil {
		return m, 0, err
	}
	if err := w.Close(); err != nil {
		return m, 0, err
	}
	if err := f.Sync(); err != nil {
		return m, 0, err
	}
	if err := f.Close(); err != nil {
		return m, 0, err
	}
	// Probe: Die fertige Datei muss sich mit derselben Passphrase lesen lassen.
	if err := verifyBackup(part, pass); err != nil {
		return m, 0, fmt.Errorf("Probe der Sicherung: %w", err)
	}
	if err := os.Rename(part, out); err != nil {
		return m, 0, err
	}
	ok = true
	var size int64
	if fi, err := os.Stat(out); err == nil {
		size = fi.Size()
	}
	return m, size, nil
}
func verifyBackup(p string, pass []byte) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := backup.Decrypt(f, pass)
	if err != nil {
		return err
	}
	_, err = backup.Verify(r)
	return err
}

// backupPassCmd: winfleet-server backup-passphrase legt die Passphrase für
// geplante Sicherungen im Datenordner ab.
func backupPassCmd(args []string) error {
	flags := flag.NewFlagSet("backup-passphrase", flag.ExitOnError)
	data := dataFlag(flags)
	flags.Parse(args)
	if err := requireDataDir(*data); err != nil {
		return err
	}
	pass, err := promptPassphrase(true)
	if err != nil {
		return err
	}
	return savePassphrase(*data, pass)
}

// savePassphrase legt die Passphrase für die tägliche .wfbak ab.
func savePassphrase(data string, pass []byte) error {
	p := filepath.Join(data, passFile)
	if err := os.WriteFile(p, pass, 0o600); err != nil {
		return err
	}
	fmt.Printf("gespeichert in %s\nDie Passphrase zusätzlich außerhalb des Servers aufbewahren (Passwortmanager): Ohne sie lässt sich keine Sicherung wiederherstellen.\n", p)
	return nil
}

// restoreCmd: winfleet-server restore -in <datei> -data <leerer Ordner>
func restoreCmd(args []string) error {
	flags := flag.NewFlagSet("restore", flag.ExitOnError)
	data := dataFlag(flags)
	in := flags.String("in", "", "Sicherungsdatei")
	pf := flags.String("passphrase-file", "", "Datei mit der Passphrase (sonst Eingabe)")
	flags.Parse(args)
	if *in == "" {
		return errors.New("-in fehlt")
	}
	if _, err := emptyDataDir(*data); err != nil {
		return err
	}
	pass, err := backupPassphrase("", *pf, false)
	if err != nil {
		return err
	}
	return restoreData(*data, *in, pass)
}

// emptyDataDir verlangt einen leeren oder noch nicht vorhandenen Ordner.
func emptyDataDir(data string) (missing bool, err error) {
	entries, err := os.ReadDir(data)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if len(entries) > 0 {
		return false, fmt.Errorf("%s ist nicht leer; nur in einen leeren Ordner wiederherstellen", data)
	}
	return false, nil
}

// restoreData stellt die Sicherung in nach data wieder her, einen leeren
// oder noch nicht vorhandenen Ordner. Bei einem Fehler bleibt nichts zurück.
func restoreData(data, in string, pass []byte) error {
	// Zuerst: Nach einem Fehler räumt cleanup den Ordner leer.
	missing, err := emptyDataDir(data)
	if err != nil {
		return err
	}
	f, err := os.Open(in)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := backup.Decrypt(f, pass)
	if err != nil {
		return err
	}
	// Erst schützen, dann schreiben: Die Dateien erben die Rechte.
	if err := datadir.Protect(data); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			cleanup(data, missing)
		}
	}()
	m, err := backup.Restore(r, data)
	if err != nil {
		return err
	}
	// Alles laden, was der Server beim Start lädt.
	c, err := ca.LoadOrCreate(filepath.Join(data, "ca"))
	if err != nil {
		return fmt.Errorf("CA aus der Sicherung: %w", err)
	}
	if _, err := auth.LoadOrCreateKey(filepath.Join(data, auth.KeyFile)); err != nil {
		return fmt.Errorf("TOTP-Schlüssel aus der Sicherung: %w", err)
	}
	// Die Datenbank ist danach wieder zu; sonst ließe Windows beim Aufräumen
	// nach einem Fehler die Dateien nicht löschen.
	agents, users, err := checkRestoredStore(data, in, m)
	if err != nil {
		return err
	}
	ok = true
	fmt.Printf("Wiederhergestellt nach %s\n  Sicherung vom  %s (Server %s), %d Dateien\n  Agents         %d\n  Konten         %d\n  CA-Fingerabdruck %s\n",
		data, m.Created.Local().Format("2006-01-02 15:04"), m.ServerVersion, len(m.Files), agents, users, c.Fingerprint())
	fmt.Println("Den Fingerabdruck mit dem bisherigen vergleichen. Der Server muss unter demselben Namen erreichbar sein wie vorher,")
	fmt.Println("denn die Agents verbinden sich mit der Adresse aus ihrem Beitritt. Für geplante Sicherungen backup-passphrase erneut setzen.")
	return nil
}

// checkRestoredStore öffnet die Datenbank wie der Server (samt Migrationen),
// zählt Agents und Konten und hält die Wiederherstellung im Audit-Log fest.
func checkRestoredStore(data, in string, m backup.Manifest) (agents, users int, err error) {
	st, err := openStore(data)
	if err != nil {
		return 0, 0, fmt.Errorf("Datenbank aus der Sicherung: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	al, err := st.ListAgents(ctx)
	if err != nil {
		return 0, 0, err
	}
	ul, err := st.ListUsers(ctx)
	if err != nil {
		return 0, 0, err
	}
	err = st.Record(ctx, cliActor, "server.restore", filepath.Base(in),
		fmt.Sprintf("Sicherung vom %s, Server %s", m.Created.Format(time.RFC3339), m.ServerVersion), time.Now())
	return len(al), len(ul), err
}

func cleanup(dir string, created bool) {
	if created {
		os.RemoveAll(dir)
		return
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// backupPassphrase liest die Passphrase aus file, sonst aus backup.pass im
// Datenordner (wenn data gesetzt ist), sonst vom Terminal.
func backupPassphrase(data, file string, confirm bool) ([]byte, error) {
	if file == "" && data != "" {
		if p := filepath.Join(data, passFile); fileExists(p) {
			file = p
		}
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		return bytes.TrimRight(b, "\r\n"), nil
	}
	return promptPassphrase(confirm)
}

func promptPassphrase(confirm bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("keine Passphrase: backup-passphrase setzen, -passphrase-file angeben oder im Terminal aufrufen")
	}
	fmt.Fprintf(os.Stderr, "Passphrase (mindestens %d Zeichen): ", backup.MinPassLen)
	p1, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(p1) < backup.MinPassLen {
		return nil, fmt.Errorf("Passphrase zu kurz, mindestens %d Zeichen", backup.MinPassLen)
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Wiederholen: ")
		p2, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(p1, p2) {
			return nil, errors.New("Eingaben stimmen nicht überein")
		}
	}
	return p1, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
