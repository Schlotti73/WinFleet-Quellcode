package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Eine VM über mehrere Stände (E47): Name statt ID, alle Dateien aus allen
// Ordnern beisammen, als ein ZIP und als Aufträge an den Host.
func TestVMBundle(t *testing.T) {
	e := newEnv(t)
	csrf := e.loggedIn()
	ctx := context.Background()
	e.srv.Agents = fakeAgents{e.st}
	a := e.enroll("HOST-01", "0.10.4", false)
	pa, _ := backup.ParseID(a)
	e.srv.Data, _ = storageRepo(t, e.now, backup.ID{0x66})

	const (
		cp   = "0a1b2c3d-0000-4000-8000-0000000000c1" // Prüfpunkt des Nutzers
		rec  = "0a1b2c3d-0000-4000-8000-0000000000f1" // Prüfpunkt der Sicherung
		gone = "0a1b2c3d-0000-4000-8000-0000000000aa" // VM mit ausgenommenen Dateien
	)
	cfg, disks := `Hyper-V\Linux\`, `Platten\Linux\`
	place := func(rel ...string) (out []hyperv.Place) {
		for _, r := range rel {
			out = append(out, hyperv.Place{Path: `C:\` + r, Volume: "Volume{abc}", Rel: r})
		}
		return out
	}
	vmcx, cpcx, rcx := cfg+`Virtual Machines\`+vmID+".vmcx", cfg+`Snapshots\`+cp+".vmcx", cfg+`Snapshots\`+rec+".vmcx"
	base, diff, active := disks+"sys.vhdx", disks+"sys_1.avhdx", disks+"sys_2.avhdx"
	desc := func(name string) string {
		d := &hyperv.Description{Format: hyperv.Format, Host: hyperv.Host{Name: "HOST-01", Version: "12.0"}, Taken: e.now,
			VM: hyperv.VM{ID: vmID, Name: name, Generation: 2, Version: "12.0", State: hyperv.StateRunning, Processors: 2, Memory: hyperv.Memory{Startup: 2 << 30},
				Disks:       []hyperv.Disk{{Slot: hyperv.Slot{Controller: "SCSI"}, Path: `C:\` + diff, Chain: []hyperv.Image{{Path: `C:\` + diff, Size: 60e9}, {Path: `C:\` + base, Size: 60e9}}}},
				Checkpoints: []hyperv.Checkpoint{{ID: cp, Name: "vor dem Update", Type: "Standard", Created: e.now, Disks: []string{`C:\` + base}}},
				Files:       []string{`C:\` + vmcx, `C:\` + cpcx, `C:\` + base, `C:\` + diff}},
			Places:      place(vmcx, cpcx, rcx, base, diff, active),
			Recovery:    &hyperv.Recovery{ID: rec, Files: []string{`C:\` + rcx, `C:\` + active}},
			Consistency: hyperv.ConsistencyCheckpoint}
		b, err := d.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	other, err := (&hyperv.Description{Format: hyperv.Format, Host: hyperv.Host{Name: "HOST-01"}, Taken: e.now,
		VM: hyperv.VM{ID: gone, Name: "Ausgenommen", Generation: 1, Version: "12.0", State: hyperv.StateOff, Files: []string{`C:\Aus\x.vhdx`}}, Consistency: hyperv.ConsistencyOff}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	files := func(name string) map[string]string {
		m := map[string]string{`Hyper-V\` + hyperv.FileName(vmID): desc(name), `Hyper-V\` + hyperv.FileName(gone): string(other), `C:\Users\anna\Brief.txt`: "x"}
		for _, f := range []string{vmcx, cpcx, rcx, base, diff, active} {
			m[`C:\`+f] = "Inhalt von " + f
		}
		// Erst nach der Beschreibung entstanden, gehört trotzdem dazu.
		m[`C:\`+strings.TrimSuffix(vmcx, "cx")+"rs"] = "Zustand"
		return m
	}
	day := func(n int) time.Time { return time.Date(2026, 12, n, 21, 0, 0, 0, time.Local) }
	run := func(n string, snap backup.ID, at time.Time, vms ...protocol.BackupVM) {
		t.Helper()
		id := strings.Repeat(n, 32)
		rep := protocol.BackupReport{Kind: protocol.BackupKindWindow}
		if vms != nil {
			rep.HyperV = &protocol.BackupHyperV{VMs: vms}
		}
		raw, _ := json.Marshal(rep)
		if err := e.st.StartBackupRun(ctx, store.BackupRun{ID: id, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: at.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.SetBackupReport(ctx, id, raw); err != nil {
			t.Fatal(err)
		}
		if err := e.st.FinishBackupRun(ctx, id, snap.String(), strings.Repeat("b", 64), 2, 250000, at); err != nil {
			t.Fatal(err)
		}
	}
	vm := func(name string, missing int) protocol.BackupVM {
		return protocol.BackupVM{ID: vmID, Name: name, State: hyperv.StateRunning, Consistency: hyperv.ConsistencyCheckpoint, BackupCount: protocol.BackupCount{Files: int64(7 - missing), Bytes: 5 << 30}, MissingTotal: missing}
	}
	excluded := protocol.BackupVM{ID: gone, Name: "Ausgenommen", State: hyperv.StateOff, Consistency: hyperv.ConsistencyOff, MissingTotal: 1, Missing: []string{`C:\Aus\x.vhdx`}}

	broken := files("Alter Name")
	delete(broken, `C:\`+base)
	s1 := addSnapshot(t, e, pa, day(1), broken)
	run("1", s1, day(1), vm("Alter Name", 1), excluded)
	s2 := addSnapshot(t, e, pa, day(2), files("Linux <1>"))
	run("2", s2, day(2), vm("Linux <1>", 0), excluded)
	s3 := addSnapshot(t, e, pa, day(3), map[string]string{`C:\Users\anna\Brief.txt`: "y"})
	run("3", s3, day(3))
	// Ein Lauf, dessen Stand die Aufbewahrung schon gelöscht hat, zählt nicht.
	run("4", backup.ID{0x99}, day(1).Add(-24*time.Hour), vm("Uralt", 0))

	stand := func(id backup.ID) string { return "/pcs/" + a + "/stand/" + id.String() }
	page := func(id backup.ID) string { return stand(id) + "/vms/" + vmID }
	get := func(u string) string {
		t.Helper()
		w := e.do("GET", u, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", u, w.Code, w.Body.String())
		}
		if dir := os.Getenv("WINFLEET_PAGES"); dir != "" { // zum Ansehen im Browser
			os.WriteFile(filepath.Join(dir, strings.NewReplacer("/", "_", "?", "_").Replace(u[1:])+".html"), w.Body.Bytes(), 0o600)
		}
		return w.Body.String()
	}

	// Ohne Index der Dateinamen zählt nur der letzte Lauf je PC; der hatte
	// keine VMs. Die Seite der VM geht trotzdem.
	if body := get("/sicherung"); strings.Contains(body, `id="vms"`) {
		t.Error("Karte ohne Index und ohne VMs im letzten Lauf")
	}
	if strings.Contains(get(page(s2)), "/fassungen") {
		t.Error("Fassungen ohne Index")
	}

	indexFiles(t, e)
	body := get("/sicherung")
	wantAll(t, "Seite Sicherung", body, `<a href="`+page(s2)+`" class="strong">Linux &lt;1&gt;</a>`, "HOST-01", localTime(day(2)), "fehlt im neuesten Stand des Hosts",
		"1 vollständig", "nur Beschreibung", "Ausgenommen")
	for _, no := range []string{"Uralt", "Alter Name", vmID + ".json"} {
		if strings.Contains(body, no) {
			t.Errorf("Seite Sicherung nennt %s", no)
		}
	}

	body = get(page(s2))
	// Sechs genannte, .vmrs und die Beschreibung.
	wantAll(t, "Seite der VM", body, "Linux &lt;1&gt;", "8 im Stand", "Festplatten", "Festplatte an SCSI 0:0", "gehört zur Festplatte an SCSI 0:0", "Konfiguration und Zustand", "Laufzeitzustand",
		"Prüfpunkt „vor dem Update“", "Prüfpunkt der Sicherung", "sys_2.avhdx", "Beschreibung der VM", page(s1), "gezeigt", "/fassungen?pfad=", s2.String()+" "+vmID)
	if strings.Contains(body, "Brief.txt") || strings.Contains(body, "fehlt im Stand</span>") {
		t.Error("fremde oder fehlende Dateien im vollständigen Stand")
	}
	wantAll(t, "unvollständig", get(page(s1)), "Alter Name", "unvollständig", "1 Datei fehlt im Stand.", `fehlt im Stand</span>`, "sys.vhdx")

	// Im Explorer und in der Liste stehen Namen.
	wantAll(t, "Baum", get(stand(s2)), `<a href="`+page(s2)+`">Linux &lt;1&gt;</a>`, `<a href="`+stand(s2)+`/vms" class="strong">Virtuelle Maschinen</a>`)
	if strings.Contains(get(stand(s2)), `name="nur" value="Hyper-V"`) {
		t.Error("Herunterladen der Beschreibungen statt der VMs")
	}
	if strings.Contains(get(stand(s3)), "Virtuelle Maschinen") {
		t.Error("VMs in einem Stand ohne VMs")
	}
	wantAll(t, "VMs des Stands", get(stand(s2)+"/vms"), `<a href="`+page(s2)+`" class="strong">Linux &lt;1&gt;</a>`, size(5<<30))

	// Alles als ein ZIP, erst nach dem Passwort.
	form := url.Values{"csrf": {csrf}}
	w := e.do("POST", page(s2)+"/herunterladen", form)
	wantAll(t, "Rückfrage", w.Body.String(), "alle 8 Dateien der VM Linux &lt;1&gt;")
	form.Set("reauth_passwort", "ein sehr langes Passwort")
	w = e.do("POST", page(s2)+"/herunterladen", form)
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, "\n"); len(names) != 8 || !strings.Contains(got, "C/Platten/Linux/sys.vhdx") || !strings.Contains(got, "Hyper-V/"+vmID+".json") {
		t.Errorf("ZIP:\n%s", got)
	}
	if list, err := e.st.AuditFor(ctx, []string{"backup.download"}, 9); err != nil || len(list) != 1 {
		t.Errorf("Audit-Log: %+v %v", list, err)
	}
	if w := e.do("POST", stand(s2)+"/vms/"+gone+"/herunterladen", form); w.Code != http.StatusConflict {
		t.Errorf("VM ohne Dateien: %d", w.Code)
	}

	// Zurückschreiben braucht die eingeschaltete Sicherung.
	if w := e.do("POST", page(s2)+"/zurueckschreiben", form); w.Code != http.StatusConflict {
		t.Errorf("Zurückschreiben ohne Sicherung: %d", w.Code)
	}
	if w := e.do("POST", "/einstellungen/global/sicherung", backupFormValues(csrf, "-erben_backup_enabled", "", "sicherung", "1")); w.Code != http.StatusSeeOther {
		t.Fatalf("einschalten: %d", w.Code)
	}
	wantAll(t, "Knopf", get(page(s2)), page(s2)+"/zurueckschreiben")
	if w := e.do("POST", page(s2)+"/zurueckschreiben", form); w.Code != http.StatusSeeOther {
		t.Fatalf("zurückschreiben: %d %s", w.Code, w.Body.String())
	}
	if jobs, err := e.st.ListJobs(ctx, a, 20); err != nil || len(jobs) != 8 {
		t.Errorf("Aufträge: %d %v", len(jobs), err)
	}
}
