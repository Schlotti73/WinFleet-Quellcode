package release

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func writeZip(t *testing.T, names ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "p.zip")
	f, _ := os.Create(p)
	zw := zip.NewWriter(f)
	for _, n := range names {
		w, _ := zw.Create(n)
		w.Write([]byte(n))
	}
	zw.Close()
	f.Close()
	return p
}

func TestExtractPackage(t *testing.T) {
	ok := writeZip(t, "server-0.9.16.json", "server-0.9.16.json.sig", ServerFileWindows, ServerFileLinux, NoticesFile,
		"keychange-1.json", "winfleet-runtime-1.1.0.zip", "winfleet-agent-0.9.16.msi", AgentFile)
	if err := ExtractPackage(ok, t.TempDir()); err != nil {
		t.Fatalf("gültiges Paket: %v", err)
	}
	for _, bad := range [][]string{
		{"../server-0.9.16.json"},
		{"sub/server-0.9.16.json"},
		{"evil.exe"},
		{"server-0.9.16.json", "SERVER-0.9.16.JSON"},
		{"runtime-1.1.0.info.json"},
	} {
		if err := ExtractPackage(writeZip(t, bad...), t.TempDir()); err == nil {
			t.Errorf("%v angenommen", bad)
		}
	}
}

func TestChannelValidate(t *testing.T) {
	c := Channel{Kind: KindChannel, Channel: ChannelPreview, Version: "0.9.16", File: PackageFile("0.9.16"),
		URL: "https://github.com/x/y/winfleet-0.9.16.zip", Size: 10, SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	c.Created = c.Created.AddDate(2026, 0, 0)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://x/y.zip", "https://x y/z.zip", "file:///C:/x.zip", "https://a\"b/"} {
		d := c
		d.URL = u
		if d.Validate() == nil {
			t.Errorf("Adresse %q angenommen", u)
		}
	}
}
