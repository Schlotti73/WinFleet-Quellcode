// Package backup sichert den Server und stellt ihn wieder her (M9).
//
// Eine Sicherung enthält alles, was ein neuer Server braucht, damit die
// Agents ihn ohne Neuinstallation wieder annehmen: Datenbank, CA (Zertifikat
// und Schlüssel), Serverzertifikat, TOTP-Schlüssel und die importierten
// Releases. Sie ist ein tar-Archiv, verschlüsselt mit einer Passphrase
// (crypt.go), denn mit dem CA-Schlüssel könnte sich jeder gegenüber allen
// Agents als Server ausgeben.
package backup

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Manifest steht als erste Datei im Archiv.
type Manifest struct {
	Format        int       `json:"format"`
	Created       time.Time `json:"created"`
	ServerVersion string    `json:"server_version"`
	Files         []string  `json:"files"`
}

const (
	manifestName = "winfleet-backup.json"
	dbName       = "winfleet.db"
	format       = 1
)

// Pflichtdateien; ohne sie nimmt kein Agent den neuen Server an oder kein
// Admin kann sich anmelden.
var required = []string{dbName, "ca/ca.pem", "ca/ca.key", "totp.key"}

// optional sind Dateien, die mitkommen, wenn es sie gibt. Das
// Serverzertifikat stellt der Server sonst neu aus. Schlüssel und
// Einrichtung des Repositorys der Datensicherung gehören dazu (I2), der
// Index backup.db nicht: Er entsteht aus dem Repository neu. Der Zeitplan
// der Wartung kommt mit, ihr Stand (maintenance.json) nicht, ebenso die
// Einrichtung der Mail mit Passwort (die .wfbak ist verschlüsselt).
var optional = []string{"ca/server.pem", "ca/server.key", "backup/repo.json", "backup/repo.key", "backup/schedule.json", "notify/mail.json", "notify/mail.pass"}

// releasesDir wird vollständig gesichert.
const releasesDir = "releases"

// Snapshot schreibt eine konsistente Kopie der Datenbank nach dst
// (store.Store.Backup).
type Snapshot func(ctx context.Context, dst string) error

// Create schreibt die Sicherung des Datenordners data als tar nach w. Die
// Datenbank kommt über snap, nie als Kopie der laufenden Datei.
func Create(ctx context.Context, data string, snap Snapshot, serverVersion string, w io.Writer) (Manifest, error) {
	tmp, err := os.MkdirTemp(data, ".backup-*")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(tmp)
	dbCopy := filepath.Join(tmp, dbName)
	if err := snap(ctx, dbCopy); err != nil {
		return Manifest{}, fmt.Errorf("Kopie der Datenbank: %w", err)
	}

	src := map[string]string{dbName: dbCopy}
	for _, n := range append(slices.Clone(required[1:]), optional...) {
		src[n] = filepath.Join(data, filepath.FromSlash(n))
	}
	for _, n := range required {
		if _, err := os.Stat(src[n]); err != nil {
			return Manifest{}, fmt.Errorf("%s fehlt: %w", n, err)
		}
	}
	for _, n := range optional {
		if _, err := os.Stat(src[n]); errors.Is(err, fs.ErrNotExist) {
			delete(src, n)
		}
	}
	relRoot := filepath.Join(data, releasesDir)
	err = filepath.WalkDir(relRoot, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && p == relRoot {
			return fs.SkipDir
		}
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			if d.IsDir() {
				// Halbfertige Importe (.tmp-*) gehören nicht dazu.
				if strings.HasPrefix(d.Name(), ".") {
					return fs.SkipDir
				}
				return nil
			}
			return fmt.Errorf("%s ist keine normale Datei", p)
		}
		rel, err := filepath.Rel(data, p)
		if err != nil {
			return err
		}
		src[filepath.ToSlash(rel)] = p
		return nil
	})
	if err != nil {
		return Manifest{}, err
	}

	m := Manifest{Format: format, Created: time.Now().UTC().Truncate(time.Second), ServerVersion: serverVersion}
	for n := range src {
		m.Files = append(m.Files, n)
	}
	slices.Sort(m.Files)
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	tw := tar.NewWriter(w)
	if err := tw.WriteHeader(&tar.Header{Name: manifestName, Mode: 0o600, Size: int64(len(mb)), ModTime: m.Created, Typeflag: tar.TypeReg}); err != nil {
		return m, err
	}
	if _, err := tw.Write(mb); err != nil {
		return m, err
	}
	for _, n := range m.Files {
		if err := addFile(tw, n, src[n], m.Created); err != nil {
			return m, err
		}
	}
	return m, tw.Close()
}

func addFile(tw *tar.Writer, name, p string, mod time.Time) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: fi.Size(), ModTime: mod, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	n, err := io.Copy(tw, f)
	if err != nil {
		return err
	}
	if n != fi.Size() {
		return fmt.Errorf("%s hat sich während der Sicherung geändert", name)
	}
	return nil
}

// Restore entpackt die Sicherung aus r nach data. data muss leer sein; der
// Aufrufer legt ihn vorher geschützt an (datadir.Protect), damit die
// Dateien die Rechte erben. Nur Dateien aus der festen Liste und unter
// releases/ werden angenommen, ohne Links und ohne Pfade nach außen.
func Restore(r io.Reader, data string) (Manifest, error) {
	entries, err := os.ReadDir(data)
	if err != nil {
		return Manifest{}, err
	}
	if len(entries) > 0 {
		return Manifest{}, fmt.Errorf("%s ist nicht leer; nur in einen leeren Ordner wiederherstellen", data)
	}
	return read(r, func(tr *tar.Reader, hdr *tar.Header) error { return extract(tr, hdr, data) })
}

// Verify liest die ganze Sicherung und prüft sie wie Restore, ohne etwas
// zu schreiben.
func Verify(r io.Reader) (Manifest, error) {
	return read(r, func(tr *tar.Reader, hdr *tar.Header) error {
		n, err := io.Copy(io.Discard, tr)
		if err == nil && n != hdr.Size {
			err = fmt.Errorf("%s unvollständig", hdr.Name)
		}
		return err
	})
}

// errFound beendet das Lesen in ServerCert.
var errFound = errors.New("gefunden")

// ServerCert liest nur das Serverzertifikat (PEM) aus der Sicherung, nil,
// wenn keins dabei ist. Die Namen darin sind die des alten Servers. Es prüft
// damit auch die Passphrase, die ganze Sicherung erst Restore.
func ServerCert(r io.Reader) ([]byte, error) {
	var out []byte
	_, err := read(r, func(tr *tar.Reader, hdr *tar.Header) error {
		if hdr.Name != "ca/server.pem" {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return err
		}
		out = b
		return errFound
	})
	if err != nil && !errors.Is(err, errFound) {
		return nil, err
	}
	return out, nil
}

func read(r io.Reader, sink func(*tar.Reader, *tar.Header) error) (Manifest, error) {
	var m Manifest
	tr := tar.NewReader(r)
	hdr, err := tr.Next()
	if err != nil {
		return m, fmt.Errorf("Archiv: %w", err)
	}
	if hdr.Name != manifestName || hdr.Size > 1<<20 {
		return m, errors.New("Archiv beginnt nicht mit dem Manifest der Sicherung")
	}
	if err := json.NewDecoder(io.LimitReader(tr, hdr.Size)).Decode(&m); err != nil {
		return m, fmt.Errorf("Manifest: %w", err)
	}
	if m.Format != format {
		return m, fmt.Errorf("Format %d der Sicherung unbekannt", m.Format)
	}
	want := map[string]bool{}
	for _, n := range m.Files {
		if !allowed(n) {
			return m, fmt.Errorf("unzulässiger Eintrag im Manifest: %q", n)
		}
		want[n] = true
	}
	for _, n := range required {
		if !want[n] {
			return m, fmt.Errorf("%s fehlt in der Sicherung", n)
		}
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, fmt.Errorf("Archiv: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !want[hdr.Name] {
			return m, fmt.Errorf("unerwarteter Eintrag im Archiv: %q", hdr.Name)
		}
		delete(want, hdr.Name)
		if err := sink(tr, hdr); err != nil {
			return m, err
		}
	}
	if len(want) > 0 {
		var missing []string
		for n := range want {
			missing = append(missing, n)
		}
		slices.Sort(missing)
		return m, fmt.Errorf("Sicherung unvollständig, es fehlen: %s", strings.Join(missing, ", "))
	}
	// Der tar-Leser hört nach dem Endblock auf. Den Rest bis zum Ende lesen,
	// damit die Entschlüsselung auch den letzten Block prüft.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return m, err
	}
	return m, nil
}

// allowed lässt nur bekannte Namen zu: die festen Dateien und normale Pfade
// unter releases/.
func allowed(n string) bool {
	if slices.Contains(required, n) || slices.Contains(optional, n) {
		return true
	}
	if !strings.HasPrefix(n, releasesDir+"/") || n != path.Clean(n) || strings.Contains(n, "\\") || strings.Contains(n, ":") {
		return false
	}
	for _, part := range strings.Split(n, "/") {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func extract(tr *tar.Reader, hdr *tar.Header, data string) error {
	p := filepath.Join(data, filepath.FromSlash(hdr.Name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, tr)
	if err != nil {
		f.Close()
		return err
	}
	if n != hdr.Size {
		f.Close()
		return fmt.Errorf("%s unvollständig", hdr.Name)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
