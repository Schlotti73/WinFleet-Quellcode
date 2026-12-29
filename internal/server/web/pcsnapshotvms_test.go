package web

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

const vmID = "0a1b2c3d-0000-4000-8000-000000000001"

// addVMSnapshot legt einen Stand mit dem Volume Hyper-V an.
func addVMSnapshot(t *testing.T, data string, pc, id backup.ID, now time.Time, files map[string][]byte, names ...string) {
	t.Helper()
	ctx := context.Background()
	s, _, _, err := backuprepo.Open(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Index.Close()
	sess := s.NewSession()
	var buf bytes.Buffer
	w, err := manifest.NewWriter(&buf, manifest.Header{Format: manifest.Format, Snapshot: id, PC: pc, Created: now})
	if err != nil {
		t.Fatal(err)
	}
	w.Add(manifest.Entry{ID: 1, Kind: manifest.Volume, Name: hyperv.VolumeGUID, Label: hyperv.VolumeLabel})
	for i, n := range names {
		hs, size, err := sess.PutStream(ctx, repo.BlobData, bytes.NewReader(files[n]))
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(manifest.Entry{ID: uint64(i + 2), Parent: 1, Kind: manifest.File, Name: n, Size: size, Chunks: hs}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	man, _, err := sess.PutStream(ctx, repo.BlobManifest, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, man); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotVMs(t *testing.T) {
	e := newEnv(t)
	e.loggedIn()
	ctx := context.Background()
	a := e.enroll("HOST-01", "0.10.0", false)
	pa, _ := backup.ParseID(a)
	data, snaps := storageRepo(t, e.now, pa, pa)
	e.srv.Data = data
	id := backup.ID{0xaa, 1}

	d := &hyperv.Description{Format: hyperv.Format, Host: hyperv.Host{Name: "HOST-01", Version: "12.0"}, Taken: e.now,
		VM: hyperv.VM{ID: vmID, Name: `Büro <1>`, Generation: 2, Version: "12.0", State: hyperv.StateRunning, Processors: 4,
			Memory: hyperv.Memory{Startup: 4 << 30, Dynamic: true, Minimum: 512 << 20, Maximum: 8 << 30}, SecureBoot: true, TPM: true,
			Disks: []hyperv.Disk{{Slot: hyperv.Slot{Controller: "SCSI"}, Path: `D:\VMs\a_1.avhdx`, Chain: []hyperv.Image{{Path: `D:\VMs\a_1.avhdx`, Size: 60e9}, {Path: `D:\VMs\a.vhdx`, Size: 60e9}}},
				{Slot: hyperv.Slot{Controller: "SCSI", Location: 1}, Path: "Disk 3", PassThrough: true}},
			Adapters: []hyperv.Adapter{{Name: "Netzwerkkarte", Switch: "Extern", MAC: "00155D010203", VLAN: 12}},
			Devices:  []string{"GpuPartitionAdapter x"}},
		Consistency: hyperv.ConsistencyCrash, Reason: hyperv.ReasonNoGuest}
	desc, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	g, err := hyperv.Seal(priv.PublicKey().Bytes(), "HOST-01", []hyperv.Certificate{{Thumbprint: "AB", Subject: "CN=Shielded VM Signing", NotAfter: e.now}}, hyperv.Secret{PFX: []byte("p"), Password: "q"})
	if err != nil {
		t.Fatal(err)
	}
	gb, _ := g.Encode()
	bad := strings.Replace(vmID, "1", "2", 1)
	addVMSnapshot(t, data, pa, id, e.now, map[string][]byte{hyperv.FileName(vmID): desc, hyperv.FileName(bad): desc, hyperv.GuardianName: gb},
		hyperv.FileName(vmID), hyperv.FileName(bad), hyperv.GuardianName)

	base := "/pcs/" + a + "/stand/" + id.String()
	if body := e.do("GET", base, nil).Body.String(); !strings.Contains(body, `href="`+base+`/vms"`) {
		t.Fatal("Verweis auf die VMs fehlt")
	}
	body := e.do("GET", base+"/vms", nil).Body.String()
	for _, want := range []string{`href="` + base + `/vms/` + vmID + `"`, "Büro &lt;1&gt;", "wie nach einem Stromausfall", "Integrationsdienst", "4 GB, dynamisch von 512 MB bis 8 GB", "CN=Shielded VM Signing", "beschreibt eine andere VM"} {
		if !strings.Contains(body, want) {
			t.Errorf("fehlt: %s", want)
		}
	}
	// Von dieser VM gibt es nur die Beschreibung.
	body = e.do("GET", base+"/vms/"+vmID, nil).Body.String()
	for _, want := range []string{"<h1 id=\"vm\">Büro &lt;1&gt;</h1>", "4 GB, dynamisch von 512 MB bis 8 GB", `D:\VMs\a_1.avhdx`, "Kette aus 2 Dateien",
		"durchgereichte Platte, nicht im Stand", "Switch „Extern“", "VLAN 12", "kommt nicht mit", "CN=Shielded VM Signing", "winfleet-restore vm -repo", id.String() + " " + vmID} {
		if !strings.Contains(body, want) {
			t.Errorf("Seite der VM, fehlt: %s", want)
		}
	}
	if strings.Contains(body, vmID+"/herunterladen") {
		t.Error("Herunterladen ohne Dateien der VM")
	}
	for _, x := range []string{strings.Replace(vmID, "1", "9", 1), "x"} {
		if w := e.do("GET", base+"/vms/"+x, nil); w.Code != http.StatusNotFound {
			t.Errorf("unbekannte VM %s: %d", x, w.Code)
		}
	}
	// Ein Stand ohne VMs und einer, den es nicht gibt.
	old := "/pcs/" + a + "/stand/" + snaps[0].String()
	if body := e.do("GET", old, nil).Body.String(); strings.Contains(body, "/vms") {
		t.Error("Verweis auf VMs ohne VMs")
	}
	if body := e.do("GET", old+"/vms", nil).Body.String(); !strings.Contains(body, "keine Beschreibungen") {
		t.Error("Hinweis ohne VMs fehlt")
	}
	if w := e.do("GET", "/pcs/"+a+"/stand/"+strings.Repeat("9", 32)+"/vms", nil); w.Code != http.StatusNotFound {
		t.Errorf("unbekannter Stand: %d", w.Code)
	}

	// PC-Detail aus dem Bericht.
	rep := protocol.BackupReport{Kind: protocol.BackupKindWindow, HyperV: &protocol.BackupHyperV{Guardian: protocol.GuardianNoKey, Notes: []string{"VM y nicht lesbar"},
		VMs: []protocol.BackupVM{{ID: vmID, Name: `Büro <1>`, State: hyperv.StateRunning, TPM: true, Consistency: hyperv.ConsistencyCrash, Reason: hyperv.ReasonNoGuest,
			Missing: []string{`\\nas\x.vhdx`}, MissingTotal: 1}}}}
	raw, _ := json.Marshal(rep)
	runID := strings.Repeat("1", 32)
	e.st.StartBackupRun(ctx, store.BackupRun{ID: runID, AgentID: a, Trigger: "schedule", PolicyVersion: "v", StartedAt: e.now.Add(-time.Hour)})
	if err := e.st.SetBackupReport(ctx, runID, raw); err != nil {
		t.Fatal(err)
	}
	e.st.FinishBackupRun(ctx, runID, id.String(), strings.Repeat("b", 64), 2, 250000, e.now.Add(-30*time.Minute))
	body = e.do("GET", "/pcs/"+a, nil).Body.String()
	for _, want := range []string{"Virtuelle Maschinen im letzten Stand", "Büro &lt;1&gt;", "nur Beschreibung", `href="` + base + `/vms/` + vmID + `"`, "backup-repo guardian-key", "VM y nicht lesbar", `href="` + base + `/vms"`} {
		if !strings.Contains(body, want) {
			t.Errorf("PC-Detail, fehlt: %s", want)
		}
	}
}
