package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Schlotti73/WinFleet/internal/agent/trust"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// readPass fragt ein Passwort ab, ohne es anzuzeigen. In Tests ersetzt.
var readPass = func(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("Passwort nur im Konsolenfenster eingeben (kein Terminal)")
	}
	fmt.Fprint(os.Stderr, prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return p, err
}

// testPassEnv ist nur für VM-Proben: Das Passwort eines Testschlüssels kommt
// aus dieser Umgebungsvariablen, damit ein Build-Skript ohne Eingaben
// signieren kann. Es gilt nie für den eingebauten Haupt- oder
// Notfallschlüssel und nur für Schlüsseldateien im Temp-Ordner.
const testPassEnv = "WINFLEET_TEST_KEY_PASS"

// testPass liefert das Passwort aus testPassEnv, wenn es für diese Datei
// und diesen Schlüssel gelten darf.
func testPass(path string, pub ed25519.PublicKey) ([]byte, bool) {
	v := os.Getenv(testPassEnv)
	if v == "" || !inTempDir(path) || builtinKey(pub) {
		return nil, false
	}
	if release.CheckKeyPassword([]byte(v)) != nil {
		return nil, false
	}
	fmt.Fprintf(os.Stderr, "Testschlüssel %s: Passwort aus %s\n", filepath.Base(path), testPassEnv)
	return []byte(v), true
}

// inTempDir meldet, ob path im Temp-Ordner liegt.
func inTempDir(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil || tmp == "" {
		return false
	}
	return strings.HasPrefix(strings.ToLower(abs), strings.ToLower(tmp)+string(filepath.Separator))
}

// builtinKey meldet, ob pub der eingebaute Haupt- oder Notfallschlüssel ist.
func builtinKey(pub ed25519.PublicKey) bool {
	for _, f := range []func() (ed25519.PublicKey, error){trust.ReleaseKey, trust.ReserveKey} {
		if k, err := f(); err == nil && k.Equal(pub) {
			return true
		}
	}
	return false
}

// newPassword fragt ein neues Passwort zweimal ab.
func newPassword(what string) ([]byte, error) {
	fmt.Printf("Neues Passwort für %s: mindestens %d Zeichen. Ohne dieses Passwort ist der Schlüssel verloren.\n"+
		"Im Passwortmanager oder versiegelt im Tresor aufbewahren, nie auf dem Stick.\n", what, release.MinKeyPassLen)
	p1, err := readPass("Passwort: ")
	if err != nil {
		return nil, err
	}
	if err := release.CheckKeyPassword(p1); err != nil {
		clear(p1)
		return nil, err
	}
	p2, err := readPass("Wiederholen: ")
	if err != nil {
		clear(p1)
		return nil, err
	}
	defer clear(p2)
	if !bytes.Equal(p1, p2) {
		clear(p1)
		return nil, errors.New("Eingaben stimmen nicht überein")
	}
	return p1, nil
}

// openKey lädt eine .wfkey. Passt der öffentliche Schlüssel im Kopf nicht zu
// want, kommt die Absage vor der Passworteingabe. Der Aufrufer überschreibt
// den Schlüssel danach mit release.Wipe.
func openKey(path string, want ed25519.PublicKey, what string) (ed25519.PrivateKey, error) {
	b, err := release.ReadKeyFile(path)
	if err != nil {
		return nil, err
	}
	pub, _ := release.KeyFilePublic(b)
	if want != nil && !pub.Equal(want) {
		return nil, fmt.Errorf("%s ist nicht der %s, der zu diesem Programm passt; nichts signiert", filepath.Base(path), what)
	}
	pass, ok := testPass(path, pub)
	if !ok {
		if pass, err = readPass(fmt.Sprintf("Passwort für %s: ", filepath.Base(path))); err != nil {
			return nil, err
		}
	}
	defer clear(pass)
	return release.DecryptKey(b, pass)
}

// writeKeyFile schreibt eine .wfkey, die es noch nicht geben darf, und
// prüft sie danach durch Entschlüsseln.
func writeKeyFile(path string, sk ed25519.PrivateKey, pass []byte) error {
	if !release.IsKeyFileName(path) {
		return fmt.Errorf("%s: Schlüsseldatei muss auf %s enden", path, release.KeyFileExt)
	}
	b, err := release.EncryptKey(sk, pass)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	back, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	chk, err := release.DecryptKey(back, pass)
	if err != nil {
		return fmt.Errorf("Probe der neuen Schlüsseldatei gescheitert: %w", err)
	}
	defer release.Wipe(chk)
	if !chk.Equal(sk) {
		return errors.New("Probe der neuen Schlüsseldatei: anderer Schlüssel")
	}
	return nil
}

func outsideRepo(p string) error {
	abs, _ := filepath.Abs(p)
	if wd, _ := os.Getwd(); strings.HasPrefix(strings.ToLower(abs), strings.ToLower(wd)+string(filepath.Separator)) {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return errors.New("der private Schlüssel darf nicht im Repository liegen")
		}
	}
	return nil
}

// protectCmd stellt den alten PEM-Schlüssel auf eine .wfkey um (E25). Der
// Schlüssel bleibt derselbe, der öffentliche im Agent also gültig.
func protectCmd(args []string) error {
	fs := flag.NewFlagSet("protect", flag.ExitOnError)
	keyPath := fs.String("key", "", "alter Schlüssel (PEM)")
	out := fs.String("out", "", "neue Schlüsseldatei (Standard: neben dem alten, Endung .wfkey)")
	pubHex := fs.String("pub", "", "nur VM-Probe: anderer erwarteter öffentlicher Schlüssel (Hex)")
	fs.Parse(args)
	if *keyPath == "" {
		return errors.New("-key fehlt")
	}
	return protect(*keyPath, *out, *pubHex, confirm)
}

func protect(keyPath, out, pubHex string, ask func(string) bool) error {
	if out == "" {
		out = strings.TrimSuffix(keyPath, filepath.Ext(keyPath)) + release.KeyFileExt
	}
	if err := outsideRepo(out); err != nil {
		return err
	}
	want, err := expectedKey(pubHex)
	if err != nil {
		return err
	}
	sk, err := release.LoadPEMKey(keyPath)
	if err != nil {
		return err
	}
	defer release.Wipe(sk)
	pub := sk.Public().(ed25519.PublicKey)
	reserve, _ := trust.ReserveKey()
	if !pub.Equal(want) && (reserve == nil || !pub.Equal(reserve)) {
		return errors.New("dieser Schlüssel passt weder zum Haupt- noch zum Notfallschlüssel im Agent; nichts umgestellt")
	}
	pass, err := newPassword(filepath.Base(out))
	if err != nil {
		return err
	}
	defer clear(pass)
	if err := writeKeyFile(out, sk, pass); err != nil {
		return err
	}
	fmt.Printf("Geschützt: %s (Probe bestanden, derselbe Schlüssel).\n", out)
	fmt.Println("Die alte Datei ist unverschlüsselt. Auf einem USB-Stick ist Löschen nicht sicher:")
	fmt.Println("Stick danach neu formatieren und nur die .wfkey zurückkopieren. Die Sicherungskopie genauso umstellen, mit demselben Passwort.")
	if ask("Alte, unverschlüsselte Datei " + keyPath + " jetzt löschen?") {
		if err := os.Remove(keyPath); err != nil {
			return err
		}
		fmt.Println("Gelöscht:", keyPath)
	}
	return nil
}

// passwdCmd ändert das Passwort einer .wfkey.
func passwdCmd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	keyPath := fs.String("key", "", "Schlüsseldatei (.wfkey)")
	fs.Parse(args)
	if *keyPath == "" {
		return errors.New("-key fehlt")
	}
	return changePassword(*keyPath)
}

func changePassword(keyPath string) error {
	sk, err := openKey(keyPath, nil, "")
	if err != nil {
		return err
	}
	defer release.Wipe(sk)
	pass, err := newPassword(filepath.Base(keyPath))
	if err != nil {
		return err
	}
	defer clear(pass)
	tmp := keyPath + ".neu" + release.KeyFileExt
	os.Remove(tmp)
	if err := writeKeyFile(tmp, sk, pass); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		return err
	}
	fmt.Println("Passwort geändert:", keyPath, "– die Sicherungskopie genauso ändern.")
	return nil
}

// keychangeCmd signiert mit dem Notfallschlüssel einen Schlüsselwechsel
// (E27). Nur im Ernstfall: Der neue Hauptschlüssel entsteht vorher mit
// keygen -replace.
func keychangeCmd(args []string) error {
	fs := flag.NewFlagSet("keychange", flag.ExitOnError)
	resPath := fs.String("reserve-key", "", "Notfallschlüssel (.wfkey)")
	newHex := fs.String("new-pub", "", "neuer öffentlicher Hauptschlüssel (Hex)")
	oldHex := fs.String("old-pub", "", "bisher geltender öffentlicher Schlüssel (Standard: der eingebaute)")
	reserveHex := fs.String("reserve-pub", "", "nur VM-Probe: anderer Notfallschlüssel (Hex) statt des eingebauten")
	seq := fs.Int("seq", 1, "laufende Nummer des Wechsels (1 beim ersten)")
	notes := fs.String("notes", "", "kurzer Grund")
	out := fs.String("out", "", "Release-Ordner, in den der Wechsel geschrieben wird")
	fs.Parse(args)
	if *resPath == "" || *newHex == "" || *out == "" {
		return errors.New("-reserve-key, -new-pub und -out nötig")
	}
	old, err := expectedKey(*oldHex)
	if err != nil {
		return err
	}
	nw, err := parsePub(*newHex)
	if err != nil {
		return err
	}
	reserve, err := trust.ReserveKey()
	if *reserveHex != "" {
		reserve, err = parsePub(*reserveHex)
	}
	if err != nil {
		return err
	}
	k := release.KeyChange{Kind: release.KindKeyChange, Seq: *seq, OldKey: hex.EncodeToString(old), NewKey: hex.EncodeToString(nw),
		Created: time.Now().UTC().Truncate(time.Second), Notes: *notes}
	if err := k.Validate(); err != nil {
		return err
	}
	if nw.Equal(reserve) {
		return errors.New("der neue Hauptschlüssel darf nicht der Notfallschlüssel sein")
	}
	fmt.Printf("Schlüsselwechsel %d:\n  alt: %s\n  neu: %s\n", k.Seq, k.OldKey, k.NewKey)
	fmt.Println("Danach nehmen Agents und Server nur noch Releases an, die mit dem neuen Schlüssel signiert sind.")
	if !confirm("Diesen Wechsel mit dem Notfallschlüssel signieren?") {
		return errors.New("abgebrochen")
	}
	sk, err := openKey(*resPath, reserve, "Notfallschlüssel")
	if err != nil {
		return err
	}
	defer release.Wipe(sk)
	b, err := release.Marshal(k)
	if err != nil {
		return err
	}
	name := filepath.Join(*out, release.KeyChangeFile(k.Seq))
	if err := os.WriteFile(name, b, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(name+".sig", release.EncodeSignature(release.Sign(sk, b)), 0o644); err != nil {
		return err
	}
	fmt.Println("geschrieben:", name)
	return nil
}

// generateKey erzeugt ein Schlüsselpaar und schreibt den privaten Teil als
// .wfkey.
func generateKey(privPath string) (ed25519.PublicKey, error) {
	if privPath == "" {
		return nil, errors.New("-private fehlt")
	}
	if err := outsideRepo(privPath); err != nil {
		return nil, err
	}
	if !release.IsKeyFileName(privPath) {
		return nil, fmt.Errorf("Schlüsseldatei muss auf %s enden", release.KeyFileExt)
	}
	if _, err := os.Stat(privPath); err == nil {
		return nil, fmt.Errorf("%s gibt es schon", privPath)
	}
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer release.Wipe(sk)
	pass, ok := testPass(privPath, pk)
	if !ok {
		if pass, err = newPassword(filepath.Base(privPath)); err != nil {
			return nil, err
		}
	}
	defer clear(pass)
	if err := writeKeyFile(privPath, sk, pass); err != nil {
		return nil, err
	}
	return pk, nil
}
