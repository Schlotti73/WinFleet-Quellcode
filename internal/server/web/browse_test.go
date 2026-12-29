package web

import (
	"archive/zip"
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
)

// indexFiles liest alle Stände in den Index der Dateinamen und hängt ihn an.
func indexFiles(t *testing.T, e *env) {
	t.Helper()
	ctx := context.Background()
	if err := e.srv.readRepo(ctx, func(rs *repo.Store) error {
		x, err := backuprepo.OpenFiles(ctx, e.srv.Data)
		if err != nil {
			return err
		}
		t.Cleanup(func() { x.Close() })
		if err := x.Sync(ctx, rs); err != nil {
			return err
		}
		for {
			id, left, err := x.Next(ctx)
			if err != nil || left == 0 {
				return err
			}
			if err := x.Add(ctx, rs, id); err != nil {
				return err
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	e.srv.Files = func(ctx context.Context) (*fileindex.Index, error) { return backuprepo.OpenFiles(ctx, e.srv.Data) }
}

// addSnapshot legt einen Stand mit den Dateien (Pfad → Inhalt) ab; ein Pfad
// mit \ am Ende ist ein leerer Ordner.
func addSnapshot(t *testing.T, e *env, pc backup.ID, at time.Time, files map[string]string) backup.ID {
	t.Helper()
	ctx := context.Background()
	id, _ := backup.NewID()
	kids, content := map[string][]string{}, map[string]string{}
	var add func(p string)
	add = func(p string) {
		up := ""
		if i := strings.LastIndexByte(p, '\\'); i >= 0 {
			up = p[:i]
			add(up)
		}
		if !slices.Contains(kids[up], p) {
			kids[up] = append(kids[up], p)
		}
	}
	for p, c := range files {
		if !strings.HasSuffix(p, `\`) {
			content[p] = c
		}
		add(strings.TrimSuffix(p, `\`))
	}
	err := e.srv.writeRepo(ctx, func(rs *repo.Store) error {
		var buf bytes.Buffer
		w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: at})
		if err != nil {
			return err
		}
		sess := rs.NewSession()
		n := uint64(0)
		var walk func(up string, parent uint64) error
		walk = func(up string, parent uint64) error {
			slices.Sort(kids[up])
			for _, p := range kids[up] {
				n++
				m := manifest.Entry{ID: n, Parent: parent, Kind: manifest.Dir, Name: p[strings.LastIndexByte(p, '\\')+1:], ModTime: at.UnixNano()}
				if c, ok := content[p]; ok {
					hs, size, err := sess.PutStream(ctx, repo.BlobData, strings.NewReader(c))
					if err != nil {
						return err
					}
					m.Kind, m.Chunks, m.Size = manifest.File, hs, size
				} else if up == "" {
					m.Kind, m.Label, m.Name, m.ModTime = manifest.Volume, m.Name, "Volume{abc}", 0
					if m.Label == hyperv.VolumeLabel {
						m.Name = hyperv.VolumeGUID
					}
				}
				if err := w.Add(m); err != nil {
					return err
				}
				if err := walk(p, m.ID); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk("", 0); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
		if err != nil {
			return err
		}
		if err := sess.Flush(ctx); err != nil {
			return err
		}
		if _, err := rs.Commit(ctx, man); err != nil {
			return err
		}
		return backuprepo.UpdateHealth(ctx, e.srv.Data, rs, e.now)
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Wie im Explorer: Baum, Blättern und Datum im selben Ordner, Fassungen,
// mehrere Einträge auf einmal.
func TestExplorer(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = fakeAgents{e.st}
	a := e.enroll("BUERO-01", "0.10.4", false)
	pa, _ := backup.ParseID(a)
	e.srv.Data, _ = storageRepo(t, e.now, backup.ID{0x66})
	day := func(n int) time.Time { return time.Date(2026, 12, n, 21, 0, 0, 0, time.Local) }
	files := map[string]string{`C:\Users\anna\Brief.txt`: "eins", `C:\Users\anna\Bilder\a.jpg`: "jpg", `C:\Users\anna\Leer\`: "", `C:\Users\bert\x`: "x", `C:\Daten\Alt\Tief\t`: "t"}
	s1 := addSnapshot(t, e, pa, day(1), files)
	files[`C:\Users\anna\Brief.txt`] = "zwei!"
	s2 := addSnapshot(t, e, pa, day(5), files)
	last := maps.Clone(files)
	delete(last, `C:\Users\anna\Bilder\a.jpg`)
	last[`C:\Users\anna\R&D <b>.txt`] = "r"
	s3 := addSnapshot(t, e, pa, day(9), last)
	indexFiles(t, e)
	url1 := func(id backup.ID) string { return "/pcs/" + a + "/stand/" + id.String() }
	get := func(u string, code int) string {
		t.Helper()
		w := e.do("GET", u, nil)
		if w.Code != code {
			t.Fatalf("%s: %d %s", u, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	const anna = "?pfad=C%3A%5CUsers%5Canna"
	body := get(url1(s2)+anna, 200)
	wantAll(t, "Ordner", body, `data-path="C:\Users\bert"`, `data-path="C:\Users\anna\Bilder"`, `aria-current="true">anna</a>`,
		url1(s1)+anna+`" class="btn small-btn" data-nav>‹ älter`, url1(s3)+anna+`" class="btn small-btn" data-nav>neuer ›`,
		`value="2026-12-05" min="2026-12-01" max="2026-12-09"`, url1(s2)+`/fassungen`+anna+`%5CBrief.txt" title="Alle Fassungen dieser Datei">2 Fass.</a>`,
		`data-more="`+url1(s2)+`/baum?pfad=C%3A%5CDaten"`, `value="C:\Users\anna\Leer"`)
	if strings.Contains(body, `data-path="C:\Daten\Alt"`) {
		t.Error("nicht gewählter Ordner ist aufgeklappt")
	}
	wantAll(t, "maskiert", get(url1(s3)+anna, 200), `R&amp;D &lt;b&gt;.txt`)
	wantAll(t, "Unterordner", get(url1(s2)+"/baum?pfad=C%3A%5CDaten", 200), `<ul><li data-path="C:\Daten\Alt">`, `class="twist"`)
	wantAll(t, "fehlender Ordner", get(url1(s3)+anna+"%5CBilder", 200), `C:\Users\anna\Bilder gibt es in diesem Stand nicht`, "R&amp;D", url1(s2)+anna+`%5CBilder"`)

	date := func(d, want string) {
		t.Helper()
		w := e.do("GET", "/pcs/"+a+"/stand?von="+s3.String()+"&pfad=C%3A%5CUsers&datum="+d, nil)
		if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != want {
			t.Errorf("%s: %d %s, erwartet %s", d, w.Code, loc, want)
		}
	}
	date("2026-12-05", url1(s2)+"?datum=2026-12-05&pfad=C%3A%5CUsers")
	date("2026-12-08", url1(s2)+"?datum=2026-12-08&pfad=C%3A%5CUsers")
	date("2026-11-01", url1(s1)+"?datum=2026-11-01&pfad=C%3A%5CUsers")
	date("2027-01-01", url1(s3)+"?datum=2027-01-01&pfad=C%3A%5CUsers")
	wantAll(t, "Datum ohne Stand", get(url1(s2)+"?datum=2026-12-08", 200), "Am 08.12.2026 gab es keinen Stand", "letzte davor")
	if w := e.do("GET", "/pcs/"+a+"/stand?von="+s3.String()+"&datum=gestern", nil); w.Code != http.StatusBadRequest {
		t.Errorf("ungültiges Datum: %d", w.Code)
	}

	body = get(url1(s3)+"/fassungen"+anna+"%5CBrief.txt", 200)
	wantAll(t, "Fassungen", body, "im neuesten Stand", localTime(day(5))+" bis "+localTime(day(9)), url1(s1)+"/herunterladen", url1(s3)+"/herunterladen")
	if strings.Contains(body, url1(s2)+"/herunterladen") {
		t.Error("unveränderte Fassung steht doppelt da")
	}
	get(url1(s3)+"/fassungen"+anna+"%5Cgibtsnicht", 404)

	// Mehrere Einträge: ein ZIP nach einer Rückfrage.
	pick := url.Values{"csrf": {csrf}, "pfad": {`C:\Users\anna\Brief.txt`, `C:\Users\anna\Bilder`}}
	w := e.do("POST", url1(s2)+"/herunterladen", pick)
	wantAll(t, "Rückfrage", w.Body.String(), `2 Einträge aus C:\Users\anna (Brief.txt, Bilder)`, `value="C:\Users\anna\Bilder"`)
	pick.Set("reauth_passwort", "ein sehr langes Passwort")
	w = e.do("POST", url1(s2)+"/herunterladen", pick)
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, " "); got != "Brief.txt Bilder/ Bilder/a.jpg" || !strings.Contains(w.Header().Get("Content-Disposition"), "BUERO-01-anna-Auswahl.zip") {
		t.Errorf("ZIP: %s %s", got, w.Header())
	}
	many := url.Values{"csrf": {csrf}}
	for i := range maxPick + 1 {
		many.Add("pfad", `C:\Users\anna\`+strings.Repeat("a", i+1))
	}
	for _, c := range []struct {
		form url.Values
		code int
	}{{many, 422}, {url.Values{"csrf": {csrf}}, 400}, {url.Values{"csrf": {csrf}, "pfad": {`C:\Users`, `C:\Users\anna`}}, 404}, {url.Values{"csrf": {csrf}, "pfad": {`C:\Users\anna\weg`}}, 404}} {
		if w := e.do("POST", url1(s2)+"/herunterladen", c.form); w.Code != c.code {
			t.Errorf("%v: %d", c.form["pfad"], w.Code)
		}
	}

	// Zurückschreiben: je Eintrag ein Auftrag mit der Nummer aus diesem Stand.
	if w := e.do("POST", "/einstellungen/global/sicherung", backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1")); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	if w := e.do("POST", url1(s2)+"/zurueckschreiben", pick); w.Code != http.StatusSeeOther {
		t.Fatalf("zurückschreiben: %d %s", w.Code, w.Body.String())
	}
	jobs, err := e.st.ListJobs(ctx, a, 9)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("Aufträge: %+v %v", jobs, err)
	}
	var params []string
	for _, j := range jobs {
		params = append(params, string(j.Command.Params))
	}
	if got := strings.Join(params, " "); !strings.Contains(got, `"entry":8,`) || !strings.Contains(got, `"entry":10,`) {
		t.Errorf("Einträge: %s", got)
	}
	if list, err := e.st.AuditFor(ctx, []string{"backup.restore"}, 9); err != nil || len(list) != 2 {
		t.Errorf("Audit-Log: %+v %v", list, err)
	}
}

// Suche über alle Stände eines PCs: Treffer führen in den Stand mit der
// neuesten passenden Fassung, Eingaben bleiben stehen, nie andere PCs.
func TestSearchPage(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	a, b := e.enroll("BUERO-01", "0.10.4", false), e.enroll("BUERO-02", "0.10.4", false)
	pa, _ := backup.ParseID(a)
	pb, _ := backup.ParseID(b)
	e.srv.Data, _ = storageRepo(t, e.now, backup.ID{0x66})
	day := func(n int) time.Time { return time.Date(2026, 12, n, 21, 0, 0, 0, time.Local) }
	s1 := addSnapshot(t, e, pa, day(1), map[string]string{`C:\Users\anna\Rechnung <1>.docx`: "eins", `C:\Users\anna\bleibt.txt`: "b"})
	s2 := addSnapshot(t, e, pa, day(5), map[string]string{`C:\Users\anna\Rechnung <1>.docx`: "zwei", `C:\Users\anna\bleibt.txt`: "b"})
	s3 := addSnapshot(t, e, pa, day(9), map[string]string{`C:\Users\anna\bleibt.txt`: "b", `C:\Daten\Rechnungen\`: ""})
	addSnapshot(t, e, pb, day(9), map[string]string{`C:\Rechnung geheim.txt`: "g"})
	base := "/pcs/" + a + "/stand/" + s3.String() + "/suche"
	get := func(q string, code int) string {
		t.Helper()
		w := e.do("GET", base+q, nil)
		if w.Code != code {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	wantAll(t, "ohne Index", get("?q=x", http.StatusServiceUnavailable), "Index der Dateinamen")
	indexFiles(t, e)
	wantAll(t, "Seite Speicher", e.do("GET", "/speicher", nil).Body.String(), "files.db", "alle Stände eingelesen")
	body := get("?pfad=C%3A%5CUsers&q=rechnung", 200)
	in2 := "/pcs/" + a + "/stand/" + s2.String()
	wantAll(t, "Treffer", body, "2 Treffer", "Rechnung &lt;1&gt;.docx", in2+"?pfad=C%3A%5CUsers%5Canna", localTime(day(5))+` <span class="badge t-warn">gelöscht`,
		in2+"/fassungen?pfad=", in2+"/herunterladen", ">Rechnungen</a>", `value="rechnung"`)
	if strings.Contains(body, "geheim") {
		t.Error("Treffer eines anderen PCs")
	}
	for _, c := range []struct{ q, has, not string }{
		{"?pfad=C%3A%5CUsers&hier=1&q=rechnung", "1 Treffer", ">Rechnungen</a>"},
		{"?q=*.txt", "bleibt.txt", "&lt;1&gt;"},
		{"?q=rechnung&weg=1", "1 Treffer", ">Rechnungen</a>"},
		{"?q=rechnung&von=2026-12-01&bis=2026-12-01", s1.String() + "/herunterladen", s2.String() + "/herunterladen"},
		{"?q=rechnung&zeit=geaendert&von=2026-12-05&bis=2026-12-05", s2.String() + "/herunterladen", ">Rechnungen</a>"},
		{"?q=gibtesnicht&weg=1", "weniger Eingrenzung", "/herunterladen"},
		{"", "nur gelöschte", ` Treffer</h2>`},
	} {
		body := get(c.q, 200)
		if !strings.Contains(body, c.has) || strings.Contains(body, c.not) {
			t.Errorf("%s: %q da %v, %q da %v", c.q, c.has, strings.Contains(body, c.has), c.not, strings.Contains(body, c.not))
		}
	}
	for q, want := range map[string]string{"?q=": "Bitte einen Namen", "?q=x&von=morgen": "gültiges Datum", "?q=x&von=2026-12-05&bis=2026-12-01": "liegt nach", "?q=" + strings.Repeat("x", 201): "zu lang"} {
		wantAll(t, q, get(q, http.StatusUnprocessableEntity), want)
	}
}
