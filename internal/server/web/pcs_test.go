package web

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

func TestBuildFleet(t *testing.T) {
	now := time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)
	agents := []store.Agent{
		{ID: "a", Hostname: "BUERO-01", Status: store.StatusActive, AgentVersion: "0.4.0", LastSeen: now.Add(-time.Minute)},
		{ID: "b", Hostname: "EMPFANG-01", Status: store.StatusActive, AgentVersion: "0.4.0", LastSeen: now, Busy: true},
		{ID: "c", Hostname: "LAGER-03", Status: store.StatusActive, AgentVersion: "0.4.0", LastSeen: now, RebootPending: true},
		{ID: "d", Hostname: "AUSSEN-NB", Status: store.StatusActive, AgentVersion: "0.4.0", LastSeen: now.Add(-9 * 24 * time.Hour)},
		{ID: "e", Hostname: "WERKSTATT", Status: store.StatusActive, AgentVersion: "0.3.0", LastSeen: now, GroupID: 7},
		{ID: "f", Hostname: "ALT", Status: store.StatusRevoked, AgentVersion: "0.9.0", LastSeen: now},
		{ID: "g", Hostname: "KAPUTT", Status: store.StatusActive, AgentVersion: "0.4.0", LastSeen: now},
	}
	stats := map[string]store.AgentStats{
		"a": {Updates: 3, NotUpdatable: 1},
		"g": {Updates: 2, LastRun: store.Job{Command: protocol.Command{ID: "j", IssuedAt: now}, Status: "failed", Error: "package_failed", Detail: "winget: 1 fehlgeschlagen"}},
	}
	f := buildFleet(agents, stats, []store.Group{{ID: 7, Name: "Lager"}}, now)
	states := map[string]string{}
	for _, p := range f.PCs {
		states[p.Hostname] = p.State
	}
	want := map[string]string{"BUERO-01": "Online", "EMPFANG-01": "Lauf läuft", "LAGER-03": "Neustart ausstehend", "AUSSEN-NB": "Lange offline",
		"WERKSTATT": "Agent veraltet", "ALT": "Gesperrt", "KAPUTT": "Lauf fehlgeschlagen"}
	for h, s := range want {
		if states[h] != s {
			t.Errorf("%s: %q, erwartet %q", h, states[h], s)
		}
	}
	// Ein gesperrter PC mit höherer Version macht die anderen nicht veraltet.
	if f.Newest != "0.4.0" {
		t.Errorf("neuester Agent %s", f.Newest)
	}
	var kinds []string
	for _, i := range f.Attention {
		kinds = append(kinds, i.PC+":"+i.Kind)
	}
	if strings.Join(kinds, ",") != "KAPUTT:Lauf fehlgeschlagen,LAGER-03:Neustart ausstehend,AUSSEN-NB:Lange offline,WERKSTATT:Agent veraltet" {
		t.Errorf("Aufmerksamkeit: %v", kinds)
	}
	if f.Tiles[0].Value != "4" || f.Tiles[1].Value != "5 von 6" || f.Tiles[2].Value != "0" || f.Tiles[3].Value != "5" || f.Tiles[4].Value != "1" {
		t.Errorf("Kennzahlen: %+v", f.Tiles)
	}
	if f.PCs[4].Group != "Lager" {
		t.Errorf("Gruppenname: %+v", f.PCs[4])
	}
}

// E19: Hinweis nach 14 Tagen ohne erfolgreichen Durchgang Windows Update;
// ohne einen solchen zählt die Zeit ab dem Beitritt.
func TestWUOverdue(t *testing.T) {
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	agent := func(id string, enrolled time.Duration, status string) store.Agent {
		return store.Agent{ID: id, Hostname: strings.ToUpper(id), Status: status, AgentVersion: "0.8.0", LastSeen: now, EnrolledAt: now.Add(-enrolled)}
	}
	agents := []store.Agent{
		agent("neu", 3*day, store.StatusActive),
		agent("nie", 20*day, store.StatusActive),
		agent("alt", 60*day, store.StatusActive),
		agent("frisch", 60*day, store.StatusActive),
		agent("grenze", 60*day, store.StatusActive),
		agent("gesperrt", 60*day, store.StatusRevoked),
	}
	stats := map[string]store.AgentStats{
		"alt":    {LastWUSuccess: now.Add(-15 * day)},
		"frisch": {LastWUSuccess: now.Add(-2 * day)},
		"grenze": {LastWUSuccess: now.Add(-14 * day)},
	}
	f := buildFleet(agents, stats, nil, now)
	got := map[string]issue{}
	for _, i := range f.Attention {
		if i.Kind == "Windows Update überfällig" {
			got[i.ID] = i
		}
	}
	if len(got) != 2 {
		t.Fatalf("Hinweise %v, erwartet nie und alt", got)
	}
	if i := got["nie"]; !strings.Contains(i.Text, "Seit dem Beitritt") || !i.Since.Equal(now.Add(-20*day)) || i.Href != "/laeufe?pc=nie" {
		t.Errorf("nie: %+v", i)
	}
	if i := got["alt"]; !strings.Contains(i.Text, "zuletzt am "+now.Add(-15*day).Local().Format("02.01.2006")) || !i.Since.Equal(now.Add(-15*day)) {
		t.Errorf("alt: %+v", i)
	}
	for _, p := range f.PCs {
		if p.ID == "alt" && len(p.Issues) != 1 {
			t.Errorf("PC-Seite alt: %+v", p.Issues)
		}
	}
}

// E34: Die Übersicht zählt offene Windows-Updates aus der täglichen Suche,
// ohne Ausnahmen und ohne das, was WinFleet nie installiert.
func TestWindowsUpdatesInOverview(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	a1 := e.enroll("BUERO-01", "0.10.0", false)
	a2 := e.enroll("LAGER-01", "0.9.4", false) // meldet noch keine Suche
	st := protocol.UpdateStatus{TriedAt: e.now, CheckedAt: e.now, Updates: []protocol.PendingUpdate{
		{ID: "KB5000001", KBs: []string{"KB5000001"}, Title: "Kumulatives Update <b>"},
		{ID: "KB5000002", KBs: []string{"KB5000002"}, Title: "Sicherheitsupdate"},
		{ID: "KB5000003", KBs: []string{"KB5000003"}, Title: "Windows 11, Version 27H2", Skipped: "feature_update"},
	}}
	if ok, err := e.st.SaveUpdateStatus(ctx, a1, st); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := e.st.SaveUpdateStatus(ctx, a1, st); ok || err != nil {
		t.Fatalf("gleicher Stand erneut gespeichert: %v %v", ok, err)
	}
	if _, err := e.st.AddExclusion(ctx, store.Actor{User: "cli"}, store.ExclusionRule{Scope: store.ScopeGlobal, Kind: protocol.ExclusionKB, Target: "KB5000002", Action: "exclude"}, e.now); err != nil {
		t.Fatal(err)
	}

	body := e.do("GET", "/", nil).Body.String()
	for _, want := range []string{`<div class="tlabel">Offene Windows-Updates</div><div class="tvalue">1</div><div class="muted small">auf 1 PC, 1 PC ohne aktuelle Suche</div>`,
		`#windows-update">1</a> <span class="muted small">+1 ausgenommen</span>`, "+1 optional", "Noch keine Suche gemeldet"} {
		if !strings.Contains(body, want) {
			t.Errorf("Übersicht ohne %q", want)
		}
	}
	body = e.do("GET", "/pcs?offen=1", nil).Body.String()
	if !strings.Contains(body, "pcrow-"+a1) || strings.Contains(body, "pcrow-"+a2) {
		t.Error("Filter „nur mit offenen Updates“")
	}

	body = e.do("GET", "/pcs/"+a1, nil).Body.String()
	for _, want := range []string{"1 offen, 1 ausgenommen, 1 optional", "Kumulatives Update &lt;b&gt;", `<span class="badge t-off">Funktionsupdate</span>`, "auswählbar ab Agent 0.11.0", `<span class="badge t-warn">offen</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("PC-Seite ohne %q", want)
		}
	}
	// Fehlschlag: Das letzte Ergebnis bleibt sichtbar, der Fehler steht dabei.
	st.TriedAt, st.Error, st.Detail = e.now.Add(time.Hour), "search_failed", "HRESULT 0x8024402C"
	if _, err := e.st.SaveUpdateStatus(ctx, a1, st); err != nil {
		t.Fatal(err)
	}
	if body = e.do("GET", "/pcs/"+a1, nil).Body.String(); !strings.Contains(body, "0x8024402C") || !strings.Contains(body, "Sicherheitsupdate") {
		t.Error("PC-Seite nach gescheiterter Suche")
	}

	e.srv.Agents = fakeAgents{e.st}
	e.do("POST", "/pcs/"+a1+"/windows-suche", url.Values{"csrf": {csrf}})
	jobs, err := e.st.ListJobs(ctx, a1, 5)
	if err != nil || len(jobs) != 1 || jobs[0].Command.Name != protocol.CmdWUScan {
		t.Errorf("Aufträge %+v %v", jobs, err)
	}
}

type fakeAgents struct{ st *store.Store }

func (f fakeAgents) Revoke(ctx context.Context, a store.Actor, id, reason string) error {
	return f.st.RevokeAgent(ctx, a, id, reason, time.Now())
}

func (f fakeAgents) PolicyChanged() {}

func (f fakeAgents) Enqueue(ctx context.Context, a store.Actor, id string, name protocol.Name, params any, lifetime time.Duration) (string, error) {
	now := time.Now()
	c, err := protocol.NewCommand(protocol.NewID(), name, params, now, lifetime)
	if err != nil {
		return "", err
	}
	return c.ID, f.st.EnqueueJob(ctx, a, id, c, now)
}

var serial int64 = 5000

func (e *env) enroll(host, version string, reboot bool) string {
	e.t.Helper()
	ctx := context.Background()
	tok, _, err := e.st.CreateEnrollmentToken(ctx, store.Actor{User: "cli"}, "", time.Hour, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	os := protocol.OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Arch: "amd64"}
	id, _, err := e.st.Enroll(ctx, tok, protocol.EnrollRequest{Hostname: host, Version: version, OS: os}, "10.0.0.5",
		func(string) (*x509.Certificate, error) {
			serial++
			return &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: e.now, NotAfter: e.now.Add(time.Hour * 24 * 365)}, nil
		}, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.Heartbeat(ctx, id, protocol.Heartbeat{Hostname: host, OS: os, Version: version, RebootPending: reboot}, "10.0.0.5", e.now); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// loggedIn richtet ein Konto ein, meldet an und liefert das CSRF-Token.
func (e *env) loggedIn() string {
	e.t.Helper()
	const pw = "ein sehr langes Passwort"
	secret, _ := e.setup("d.admin", pw)
	e.now = e.now.Add(30 * time.Second)
	if w := e.login("d.admin", pw, auth.Code(secret, e.now)); w.Code != http.StatusSeeOther {
		e.t.Fatalf("Anmeldung: %d", w.Code)
	}
	return hidden(e.do("GET", "/", nil).Body.String())["csrf"]
}

func TestPCPages(t *testing.T) {
	e := newEnv(t)
	e.srv.Agents = fakeAgents{e.st}
	e.srv.CAFingerprint, e.srv.AgentURL = "ab12cd", "https://srv:8443"
	csrf := e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.4.0", false)
	a2 := e.enroll("LAGER-03", "0.4.0", true)
	a3 := e.enroll("WERKSTATT", "0.3.0", false)
	ctx := context.Background()
	if _, err := e.st.SaveInventory(ctx, a1, protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		{ID: "7zip.7zip", Name: "7-Zip <b>fett</b>", Source: "winget", InstalledVersion: "26.05", AvailableVersion: "26.06", UpdateAvailable: true, InstallerType: "msi"},
		{ID: "Microsoft.AppInstaller", Name: "App Installer", Source: "winget", InstalledVersion: "1", AvailableVersion: "2", UpdateAvailable: true, InstallerType: "msix"},
	}}); err != nil {
		t.Fatal(err)
	}

	body := e.do("GET", "/", nil).Body.String()
	for _, want := range []string{"Braucht Aufmerksamkeit", "Neustart ausstehend", "Agent veraltet", "LAGER-03", "WERKSTATT", "+1 nicht aktualisierbar", "3 von 3"} {
		if !strings.Contains(body, want) {
			t.Errorf("Übersicht ohne %q", want)
		}
	}

	// Gruppe anlegen, PCs zuweisen, danach filtern.
	if w := e.do("POST", "/gruppen", url.Values{"csrf": {csrf}, "name": {"Lager"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Gruppe anlegen: %d", w.Code)
	}
	if w := e.do("POST", "/gruppen", url.Values{"csrf": {csrf}, "name": {"lager"}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("doppelte Gruppe: %d", w.Code)
	}
	groups, _ := e.st.ListGroups(ctx)
	gid := groups[0].ID
	gidStr := itoa(gid)
	if w := e.do("POST", "/gruppen", url.Values{"name": {"ohne Token"}}); w.Code != http.StatusForbidden {
		t.Errorf("ohne CSRF: %d", w.Code)
	}
	w := e.do("POST", "/pcs/gruppe", url.Values{"csrf": {csrf}, "id": {a2, a3}, "gruppe": {gidStr}, "zurueck": {"//boese.example/"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/pcs?ok=gruppe" {
		t.Fatalf("Zuweisen: %d %s", w.Code, w.Header().Get("Location"))
	}
	body = e.do("GET", "/pcs?gruppe="+gidStr, nil).Body.String()
	if !strings.Contains(body, "LAGER-03") || strings.Contains(body, ">BUERO-01<") || !strings.Contains(body, "2 von 3 PCs") {
		t.Errorf("Filter nach Gruppe:\n%s", body)
	}
	if body := e.do("GET", "/pcs?q=buero", nil).Body.String(); !strings.Contains(body, "1 von 3 PCs") {
		t.Error("Suche")
	}

	// PC-Detail: Inventar mit maskiertem Namen und MSIX-Zustand.
	body = e.do("GET", "/pcs/"+a1, nil).Body.String()
	if !strings.Contains(body, "7-Zip &lt;b&gt;fett&lt;/b&gt;") || !strings.Contains(body, "nicht aktualisierbar") || !strings.Contains(body, "1 mit Update") {
		t.Errorf("PC-Detail:\n%s", body)
	}
	if w := e.do("GET", "/pcs/gibtsnicht", nil); w.Code != http.StatusNotFound {
		t.Errorf("unbekannter PC: %d", w.Code)
	}

	// Sperren mit Bestätigung.
	body = e.do("GET", "/pcs/"+a3+"/sperren", nil).Body.String()
	if !strings.Contains(body, "1 PC sperren?") || !strings.Contains(body, "WERKSTATT ("+a3+")") {
		t.Errorf("Bestätigung:\n%s", body)
	}
	if w := e.do("POST", "/pcs/"+a3+"/sperren", url.Values{"csrf": {csrf}, "grund": {"ausgemustert"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("Sperren: %d", w.Code)
	}
	if ag, _ := e.st.GetAgent(ctx, a3); ag.Status != store.StatusRevoked {
		t.Error("nicht gesperrt")
	}
	if w := e.do("GET", "/pcs/"+a3+"/sperren", nil); w.Code != http.StatusConflict {
		t.Errorf("zweites Sperren: %d", w.Code)
	}

	// Gesperrte PCs sind ausgeblendet, bis man sie anzeigen lässt.
	body = e.do("GET", "/pcs", nil).Body.String()
	if strings.Contains(body, ">WERKSTATT<") || !strings.Contains(body, "1 gesperrter PC ausgeblendet") {
		t.Errorf("gesperrter PC in der Liste:\n%s", body)
	}
	if body := e.do("GET", "/pcs?gesperrte=1", nil).Body.String(); !strings.Contains(body, ">WERKSTATT<") || strings.Contains(body, "ausgeblendet") {
		t.Errorf("gesperrte anzeigen:\n%s", body)
	}

	// Löschen nur nach dem Sperren, mit Bestätigung.
	if w := e.do("GET", "/pcs/"+a1+"/loeschen", nil); w.Code != http.StatusConflict {
		t.Errorf("Löschen eines aktiven PCs: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+a1+"/loeschen", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Errorf("Löschen eines aktiven PCs ohne Rückfrage: %d", w.Code)
	}
	if body := e.do("GET", "/pcs/"+a3, nil).Body.String(); !strings.Contains(body, "/pcs/"+a3+"/loeschen") {
		t.Error("Knopf Löschen fehlt beim gesperrten PC")
	}
	if body := e.do("GET", "/pcs/"+a3+"/loeschen", nil).Body.String(); !strings.Contains(body, "1 PC löschen?") || !strings.Contains(body, "WERKSTATT ("+a3+")") {
		t.Errorf("Bestätigung Löschen:\n%s", body)
	}
	if w := e.do("POST", "/pcs/"+a3+"/loeschen", url.Values{"grund": {"x"}}); w.Code != http.StatusForbidden {
		t.Errorf("Löschen ohne CSRF: %d", w.Code)
	}
	if w := e.do("POST", "/pcs/"+a3+"/loeschen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/pcs?ok=pc-geloescht" {
		t.Fatalf("Löschen: %d %s", w.Code, w.Header().Get("Location"))
	}
	if _, err := e.st.GetAgent(ctx, a3); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("PC nach dem Löschen: %v", err)
	}
	if body := e.do("GET", "/pcs", nil).Body.String(); strings.Contains(body, "ausgeblendet") {
		t.Error("gelöschter PC noch gezählt")
	}

	// Tokens: nur einmal sichtbar, mit Beitrittsbefehl; zurückziehen.
	w = e.do("POST", "/tokens", url.Values{"csrf": {csrf}, "notiz": {"BUERO-07"}, "laufzeit": {"24h"}})
	body = w.Body.String()
	m := regexp.MustCompile(`WINFLEET_TOKEN = '([A-Z2-7]{40,})'`).FindStringSubmatch(body)
	if w.Code != 200 || m == nil || !strings.Contains(body, "-server https://srv:8443 -fingerprint ab12cd") {
		t.Fatalf("Token erstellen: %d\n%s", w.Code, body)
	}
	if strings.Contains(e.do("GET", "/tokens", nil).Body.String(), m[1]) {
		t.Error("Token später noch sichtbar")
	}
	tokens, _ := e.st.ListEnrollmentTokens(ctx, 1)
	if w := e.do("POST", "/tokens/"+itoa(tokens[0].ID)+"/zurueckziehen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("Zurückziehen: %d", w.Code)
	}
	if w := e.do("POST", "/tokens/"+itoa(tokens[0].ID)+"/zurueckziehen", url.Values{"csrf": {csrf}}); w.Code != http.StatusConflict {
		t.Errorf("zweimal zurückziehen: %d", w.Code)
	}

	// Gruppe löschen mit Bestätigung.
	if body := e.do("GET", "/gruppen/"+gidStr+"/loeschen", nil).Body.String(); !strings.Contains(body, "1 PC ist danach ohne Gruppe") {
		t.Errorf("Löschbestätigung:\n%s", body)
	}
	if w := e.do("POST", "/gruppen/"+gidStr+"/loeschen", url.Values{"csrf": {csrf}}); w.Code != http.StatusSeeOther {
		t.Errorf("Löschen: %d", w.Code)
	}

	// Alles steht im Audit-Log, auch auf der Seite.
	body = e.do("GET", "/audit", nil).Body.String()
	for _, a := range []string{"group.create", "agent.group", "agent.revoke", "token.create", "token.withdraw", "group.delete", "login.success"} {
		if !strings.Contains(body, a) {
			t.Errorf("Audit-Seite ohne %s", a)
		}
	}
}

func itoa(n int64) string { return big.NewInt(n).String() }

// Ein Update mit wirksamer Ausnahme gilt nicht als offen und ist auf der
// PC-Seite als ausgenommen markiert. Freigabe auf PC-Ebene und abgelaufene
// Ausnahmen heben die Sperre auf, wie im Agent.
func TestExcludedUpdates(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a1 := e.enroll("BUERO-01", "0.4.0", false)
	ctx := context.Background()
	if _, err := e.st.SaveInventory(ctx, a1, protocol.Inventory{CollectedAt: e.now, Packages: []protocol.InventoryPackage{
		{ID: "Mozilla.Firefox", Name: "Firefox", Source: "winget", InstalledVersion: "140", AvailableVersion: "141", UpdateAvailable: true, InstallerType: "exe"},
		{ID: "Git.Git", Name: "Git", Source: "winget", InstalledVersion: "2.50", AvailableVersion: "2.51", UpdateAvailable: true, InstallerType: "inno"},
		{ID: "Notepad++.Notepad++", Name: "Notepad Plus", Source: "winget", InstalledVersion: "8.8", AvailableVersion: "8.9", UpdateAvailable: true, InstallerType: "nullsoft"},
		{ID: "7zip.7zip", Name: "7-Zip", Source: "winget", InstalledVersion: "26.06", InstallerType: "msi"},
	}}); err != nil {
		t.Fatal(err)
	}
	cli := store.Actor{User: "cli"}
	for _, r := range []store.ExclusionRule{
		{Scope: store.ScopeGlobal, Kind: protocol.ExclusionPackage, Target: "mozilla.firefox", Action: "exclude", Reason: "Fachanwendung braucht 140"},
		{Scope: store.ScopeGlobal, Kind: protocol.ExclusionPackage, Target: "Git.Git", Action: "exclude"},
		{Scope: store.ScopePC, ScopeID: a1, Kind: protocol.ExclusionPackage, Target: "Git.Git", Action: "allow"},
		{Scope: store.ScopeGlobal, Kind: protocol.ExclusionPackage, Target: "Notepad++.Notepad++", Action: "exclude", Until: e.now.Add(time.Minute)},
		{Scope: store.ScopeGlobal, Kind: protocol.ExclusionPackage, Target: "7zip.7zip", Action: "exclude", Reason: "Lizenz"},
	} {
		if _, err := e.st.AddExclusion(ctx, cli, r, e.now); err != nil {
			t.Fatal(err)
		}
	}
	e.now = e.now.Add(5 * time.Minute) // Notepad++-Ausnahme ist abgelaufen

	body := e.do("GET", "/pcs/"+a1, nil).Body.String()
	row := func(name string) string {
		i := strings.Index(body, `<td class="strong">`+name+`</td>`)
		if i < 0 {
			t.Fatalf("Zeile %s fehlt", name)
		}
		j := strings.Index(body[i:], "</tr>")
		return body[i : i+j]
	}
	if r := row("Firefox"); !strings.Contains(r, "ausgenommen") || strings.Contains(r, "Update verfügbar") || !strings.Contains(r, "Ausnahme global: Fachanwendung braucht 140") {
		t.Errorf("Firefox:\n%s", r)
	}
	if r := row("Git"); !strings.Contains(r, "Update verfügbar") || strings.Contains(r, "ausgenommen") {
		t.Errorf("Git mit Freigabe am PC:\n%s", r)
	}
	if r := row("Notepad Plus"); !strings.Contains(r, "Update verfügbar") {
		t.Errorf("Notepad++ mit abgelaufener Ausnahme:\n%s", r)
	}
	if r := row("7-Zip"); !strings.Contains(r, "aktuell") || !strings.Contains(r, "Ausnahme global: Lizenz") {
		t.Errorf("7-Zip aktuell mit Ausnahme:\n%s", r)
	}
	if !strings.Contains(body, "2 mit Update, 1 mit Update ausgenommen") {
		t.Error("Zählung auf der PC-Seite")
	}

	body = e.do("GET", "/", nil).Body.String()
	if !strings.Contains(body, `<div class="tlabel">Offene Programm-Updates</div><div class="tvalue">2</div>`) || !strings.Contains(body, "+1 ausgenommen") {
		t.Errorf("Übersicht:\n%s", body)
	}
}
