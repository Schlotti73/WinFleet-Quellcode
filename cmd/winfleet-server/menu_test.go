package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/console"
	"github.com/Schlotti73/WinFleet/internal/release"
)

// Ohne ausdrückliche Zustimmung zur Lizenz richtet der Assistent nichts ein.
func TestAcceptLicense(t *testing.T) {
	for in, ok := range map[string]bool{"1\n": true, "2\n1\n": true, "x\n1\n": true, "3\n": false, "\n": false, "": false, "2\n": false} {
		var out bytes.Buffer
		err := acceptLicense(&console.IO{In: bufio.NewReader(strings.NewReader(in)), Out: &out})
		if (err == nil) != ok || (!ok && !errors.Is(err, console.ErrAbort)) {
			t.Errorf("%q: %v", in, err)
		}
		if !strings.Contains(out.String(), "auf eigene Gefahr") {
			t.Errorf("%q: Hinweise fehlen", in)
		}
		if strings.HasPrefix(in, "2") != strings.Contains(out.String(), "8. Haftungsausschluss") {
			t.Errorf("%q: Lizenztext", in)
		}
	}
	dir := t.TempDir()
	if err := writeLicense(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, release.LicenseFile)); !bytes.Contains(b, []byte("EUPL, Version 1.2")) {
		t.Error("LICENSE.txt")
	}
}

func TestRedact(t *testing.T) {
	tok := "q3E9zL0bYk1V_xT-7uR2mN8pW4sA6dF5gH0jK2lZ9cX"
	sha := strings.Repeat("ab12", 16)
	in := "link=https://srv:8444/setup?t=" + tok + " sha256=" + sha
	out := redact(in)
	if strings.Contains(out, tok) || !strings.Contains(out, "setup?t=<entfernt>") || !strings.Contains(out, sha) {
		t.Fatalf("%s", out)
	}
}

func TestSuggestAndCheckNames(t *testing.T) {
	got := strings.Join(suggestNames("SRV01", "firma.lan", []string{"192.168.10.5"}), ",")
	if got != "winfleet.firma.lan,srv01.firma.lan,srv01,192.168.10.5" {
		t.Fatal(got)
	}
	if got := strings.Join(suggestNames("srv01", "", nil), ","); got != "srv01" {
		t.Fatal(got)
	}
	list, err := checkNames(" Winfleet.firma.lan, srv01,192.168.10.5,srv01 ")
	if err != nil || strings.Join(list, ",") != "winfleet.firma.lan,srv01,192.168.10.5" {
		t.Fatalf("%v %v", list, err)
	}
	for _, bad := range []string{"", " , ", "srv 01", "-srv", "srv_01"} {
		if _, err := checkNames(bad); err == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
}

func TestParseServiceArgs(t *testing.T) {
	o := parseServiceArgs([]string{`C:\Program Files\WinFleet\winfleet-server.exe`, "service", "-data", `C:\ProgramData\WinFleet\data`,
		"-agent-addr", ":9443", "-web-addr", ":443", "-names", "winfleet.firma.lan,srv01"})
	if o.data != `C:\ProgramData\WinFleet\data` || o.addr != ":9443" || o.webAddr != ":443" || o.names != "winfleet.firma.lan,srv01" {
		t.Fatalf("%+v", o)
	}
	if firstName(o) != "winfleet.firma.lan" {
		t.Fatal(firstName(o))
	}
	if o := parseServiceArgs([]string{"x.exe", "service", "-data", "D:\\d"}); o.addr != ":8443" || o.webAddr != ":8444" {
		t.Fatalf("Vorgaben: %+v", o)
	}
}

func TestDiagPackage(t *testing.T) {
	data := t.TempDir()
	tok := "q3E9zL0bYk1V_xT-7uR2mN8pW4sA6dF5gH0jK2lZ9cX"
	os.MkdirAll(filepath.Join(data, "log"), 0o700)
	os.MkdirAll(filepath.Join(data, "ca"), 0o700)
	os.WriteFile(filepath.Join(data, "log", "server.log"), []byte("start\nlink=https://x/setup?t="+tok+"\n"), 0o600)
	os.WriteFile(filepath.Join(data, "ca", "ca.key"), []byte("GEHEIM"), 0o600)
	os.WriteFile(filepath.Join(data, "winfleet.db"), []byte("DATENBANK"), 0o600)
	files := diagFiles(data, "Dienst: läuft\n", time.Now())
	p := filepath.Join(t.TempDir(), "diag.zip")
	if err := writeDiag(p, files); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(p)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, _ := f.Open()
		b := make([]byte, f.UncompressedSize64)
		rc.Read(b)
		rc.Close()
		s := string(b)
		if strings.Contains(s, tok) || strings.Contains(s, "GEHEIM") || strings.Contains(s, "DATENBANK") {
			t.Errorf("%s enthält Geheimnisse:\n%s", f.Name, s)
		}
	}
	if strings.Join(names, ",") != "server.log,zustand.txt" {
		t.Fatalf("Inhalt %v", names)
	}
	if !strings.Contains(string(files["zustand.txt"]), "ca.key") {
		t.Error("Liste der Dateien fehlt")
	}
	if err := writeDiag(p, files); err == nil {
		t.Error("vorhandene Datei überschrieben")
	}
}

func TestPackageRelease(t *testing.T) {
	dir := t.TempDir()
	if v := packageRelease(dir); v != "" {
		t.Fatal(v)
	}
	for _, n := range []string{"agent-0.9.16.json", "agent-0.9.16.json.sig", "agent-0.9.17.json", "agent-0.9.9.json", "agent-0.9.9.json.sig"} {
		os.WriteFile(filepath.Join(dir, n), []byte("{}"), 0o600)
	}
	if v := packageRelease(dir); v != "0.9.16" {
		t.Fatal(v) // 0.9.17 ohne Signatur zählt nicht
	}
}
