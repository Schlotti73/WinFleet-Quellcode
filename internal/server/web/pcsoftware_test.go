package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// E39, E40: Größe im Inventar, Messen, Entfernen mit Eingabe des Namens.
func TestInventorySizeAndRemove(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = clockAgents{fakeAgents{e.st}, &e.now}
	a, old := e.enroll("BUERO-01", "0.10.2", false), e.enroll("LAGER-01", "0.10.1", false)
	const entry = `ARP\Machine\X64\{8A1B5C3D-0000-4F2E-9A11-123456789ABC}`
	pkg := func(id, name string, f func(*protocol.InventoryPackage)) protocol.InventoryPackage {
		p := protocol.InventoryPackage{ID: id, Name: name, InstalledVersion: "1.0"}
		if f != nil {
			f(&p)
		}
		return p
	}
	removal := func(r string) func(*protocol.InventoryPackage) {
		return func(p *protocol.InventoryPackage) { p.Removal = r }
	}
	inv := protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		pkg("Mozilla.Firefox", "Firefox", func(p *protocol.InventoryPackage) {
			p.Source, p.Size, p.SizeFrom = "winget", 250e6, protocol.SizeInstaller
		}),
		pkg(entry, "Fach  <b>programm</b>", func(p *protocol.InventoryPackage) {
			p.Size, p.SizeFrom, p.MeasuredAt, p.Removal = 1.5e9, protocol.SizeMeasured, e.now, protocol.RemovalOK
		}),
		pkg(`ARP\Machine\X64\WF`, "WinFleet-Agent", removal(protocol.RemovalAgent)),
		pkg(`ARP\Machine\X64\Alt`, "Alt", removal(protocol.RemovalNoQuiet)),
		pkg(`ARP\Machine\X64\Neu`, "Unbekannt", nil),
	}}
	for _, id := range []string{a, old} {
		if _, err := e.st.SaveInventory(ctx, id, inv); err != nil {
			t.Fatal(err)
		}
	}
	link := "/pcs/" + a + "/entfernen?" + url.Values{"eintrag": {entry}}.Encode()
	body := e.do("GET", "/pcs/"+a, nil).Body.String()
	wantAll(t, "PC", body, "(laut Installer)", "250,0 MB", "1,5 GB", "gemessen "+e.now.Local().Format("02.01.2006"), ">–<",
		"/messen\"", `href="`+strings.ReplaceAll(link, "&", "&amp;")+`"`, "nur am PC entfernbar: WinFleet selbst",
		"nur am PC entfernbar: kein stiller Deinstaller")
	if n := strings.Count(body, "Entfernen …</a>"); n != 1 {
		t.Errorf("%d Verweise zum Entfernen", n)
	}
	if body := e.do("GET", "/pcs/"+old, nil).Body.String(); strings.Contains(body, "/messen\"") || strings.Contains(body, "/entfernen?") {
		t.Error("Knöpfe bei altem Agent")
	}

	jobs := func(id string, name protocol.Name) (out []store.Job) {
		t.Helper()
		all, err := e.st.ListJobs(ctx, id, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range all {
			if j.Command.Name == name {
				out = append(out, j)
			}
		}
		return out
	}

	// Rückfrage: maskierter Name, Warnungen erst mit Anlass.
	body = e.do("GET", link, nil).Body.String()
	wantAll(t, "Rückfrage", body, "BUERO-01: Fach &lt;b&gt;programm&lt;/b&gt;, Version 1.0", `name="bestaetigung"`, "höchstens 30 Minuten")
	if strings.Contains(body, "jemand angemeldet") {
		t.Error("Warnung ohne angemeldeten Nutzer")
	}
	os := protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}
	if err := e.st.Heartbeat(ctx, a, protocol.Heartbeat{Hostname: "BUERO-01", OS: os, Version: "0.10.2", LoggedOnUsers: 1}, "10.0.0.5", e.now); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "Rückfrage", e.do("GET", link, nil).Body.String(), "jemand angemeldet")

	const typed = "Fach <b>programm</b>"
	at := func(id, entry string) string {
		return "/pcs/" + id + "/entfernen?" + url.Values{"eintrag": {entry}}.Encode()
	}
	for name, c := range map[string]struct {
		link, typed string
		code        int
	}{
		"falscher Name":     {link, "Fachprogramm", http.StatusBadRequest},
		"ohne Name":         {link, "", http.StatusBadRequest},
		"alter Agent":       {at(old, entry), typed, http.StatusConflict},
		"gesperrt":          {at(a, `ARP\Machine\X64\WF`), "WinFleet-Agent", http.StatusConflict},
		"nicht gemeldet":    {at(a, `ARP\Machine\X64\Neu`), "Unbekannt", http.StatusConflict},
		"aus winget":        {at(a, "Mozilla.Firefox"), "Firefox", http.StatusNotFound},
		"nicht im Inventar": {at(a, `ARP\Machine\X64\Fremd`), "Fremd", http.StatusNotFound},
		"fremder PC":        {at(strings.Repeat("0", 32), entry), typed, http.StatusNotFound},
	} {
		if w := e.do("POST", c.link, url.Values{"csrf": {csrf}, "bestaetigung": {c.typed}}); w.Code != c.code {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := e.do("POST", link, url.Values{"bestaetigung": {typed}}); w.Code == http.StatusSeeOther {
		t.Error("Entfernen ohne CSRF-Token")
	}
	if n := len(jobs(a, protocol.CmdSoftwareRemove)) + len(jobs(old, protocol.CmdSoftwareRemove)); n != 0 {
		t.Fatalf("%d Aufträge ohne gültige Bestätigung", n)
	}
	for range 2 {
		if w := e.do("POST", link, url.Values{"csrf": {csrf}, "bestaetigung": {" " + typed + " "}}); w.Code != http.StatusSeeOther {
			t.Fatalf("Entfernen: %d", w.Code)
		}
	}
	js := jobs(a, protocol.CmdSoftwareRemove)
	if len(js) != 1 || !strings.Contains(string(js[0].Command.Params), "8A1B5C3D") || js[0].Command.ExpiresAt.Sub(js[0].Command.IssuedAt) != softwareLifetime {
		t.Fatalf("Aufträge %+v", js)
	}
	log, err := e.st.AuditFor(ctx, []string{"software.remove"}, 10)
	if err != nil || len(log) != 1 || !strings.Contains(log[0].Detail, typed+" 1.0") || log[0].Target != a {
		t.Fatalf("Audit-Log %+v %v", log, err)
	}
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	wantAll(t, "danach", body, "wird entfernt", "Programm entfernen vom")
	if strings.Contains(body, "/entfernen?") {
		t.Error("Verweis trotz laufendem Auftrag")
	}
	if err := e.st.SaveResult(ctx, a, protocol.Result{CommandID: js[0].Command.ID, Status: protocol.AckFailed, Error: protocol.ErrCodeStillThere,
		Detail: "steht noch in der Liste", StartedAt: e.now, FinishedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "gescheitert", e.do("GET", "/pcs/"+a, nil).Body.String(), "/entfernen?", "still_there")

	// Messen: ein Auftrag, auch nach zwei Klicks; nicht bei altem Agent.
	for range 2 {
		if w := e.do("POST", "/pcs/"+a+"/messen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
			t.Fatalf("Messen: %d", w.Code)
		}
	}
	if w := e.do("POST", "/pcs/"+old+"/messen", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Errorf("Messen bei altem Agent: %d", w.Code)
	}
	if n, m := len(jobs(a, protocol.CmdInventoryMeasure)), len(jobs(old, protocol.CmdInventoryMeasure)); n != 1 || m != 0 {
		t.Errorf("%d und %d Messaufträge", n, m)
	}
	wantAll(t, "Messung läuft", e.do("GET", "/pcs/"+a, nil).Body.String(), "Größen werden gemessen")

	// Alles bekannt: kein Knopf.
	inv.CollectedAt = e.now.Add(time.Minute)
	inv.Packages = inv.Packages[:2]
	if _, err := e.st.SaveInventory(ctx, a, inv); err != nil {
		t.Fatal(err)
	}
	if body := e.do("GET", "/pcs/"+a, nil).Body.String(); strings.Contains(body, "/messen\"") || strings.Contains(body, ">Größen werden gemessen<") {
		t.Error("Messen ohne fehlende Größe angeboten")
	}
}

func TestRemoveWarnings(t *testing.T) {
	for name, want := range map[string]string{
		"NVIDIA Grafiktreiber 580.1":                     "Treiber",
		"Realtek Audio Driver":                           "Treiber",
		"Microsoft Visual C++ 2015-2022 Redistributable": "Laufzeitbibliothek",
		"Microsoft .NET Runtime - 8.0.11 (x64)":          "Laufzeitbibliothek",
		"Java 8 Update 431":                              "Laufzeitbibliothek",
		"ESET Endpoint Antivirus":                        "Virenschutz",
		"G DATA CLIENT":                                  "Virenschutz",
		"Tracking Database":                              "",
		"JavaScript-Editor":                              "",
		"Netzbetreiber-Portal":                           "",
		"KeePassXC":                                      "",
		"Presets":                                        "",
	} {
		w := removeWarnings(name, 0)
		if (want == "" && len(w) != 0) || (want != "" && (len(w) != 1 || !strings.Contains(w[0], want))) {
			t.Errorf("%s: %q", name, w)
		}
	}
}
