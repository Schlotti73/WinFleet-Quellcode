package hypervhost

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

type fake struct {
	out      string
	err      error
	password string
	params   string
}

func (f *fake) Run(_ context.Context, script string, params any, _ time.Duration) (runner.Result, error) {
	if script != ps.HyperV {
		return runner.Result{}, errors.New(script)
	}
	b, _ := json.Marshal(params)
	f.params = string(b)
	if p, ok := params.(map[string]string); ok {
		f.password = p["pfx_password"]
	}
	return runner.Result{Data: []byte(f.out)}, f.err
}

const vm = `{"id":"0a1b2c3d-0000-4000-8000-00000000000%d","name":%q,"generation":%d,"version":"12.0","state":"running","processors":2,
"memory":{"startup":1073741824,"dynamic":false,"minimum":0,"maximum":0},"config_path":"C:\\VMs","snapshot_path":"C:\\VMs","start_action":"Nothing","start_delay":0,
"stop_action":"Save","checkpoint_type":"Production","notes":"Zeile 1\r\nZeile 2","nested_virt":false,"compat_cpu":false,"secure_boot":true,"secure_boot_template":"MicrosoftWindows",
"tpm":%v,"shielded":false,"disks":[{"controller":"SCSI","number":0,"location":0,"path":"C:\\VMs\\a.vhdx","pass_through":false,"chain":[{"path":"C:\\VMs\\a.vhdx","parent":"","type":"Dynamic","size":1000}]}],
"dvds":[{"controller":"SCSI","number":0,"location":1,"path":""}],"adapters":[{"name":"Netzwerkkarte","switch":"Default Switch","mac":"00155D010203","dynamic_mac":true,"legacy":false,"spoofing":false,"vlan_mode":"Untagged","vlan":0}],
"checkpoints":[{"id":"0a1b2c3d-0000-4000-8000-0000000000ff","name":"vorher","parent":"","type":"Production","created":"2026-12-23T10:00:00.0000000Z","disks":["C:\\VMs\\a.vhdx"]}],
"devices":[],"guest_backup":true,"files":["C:\\VMs\\a.vhdx"]}`

func TestRead(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := hex.EncodeToString(priv.PublicKey().Bytes())
	f := &fake{out: `{"host":{"name":"PC-01","build":"26200","processor":"CPU","version":"12.0"},"vms":[` +
		fmt.Sprintf(vm, 1, "Büro", 2, true) + "," + fmt.Sprintf(vm, 2, "kaputt", 7, false) + `],"certificates":[{"thumbprint":"AB","subject":"CN=x","not_after":"2036-01-01T00:00:00Z"}],"pfx":"` +
		base64.StdEncoding.EncodeToString([]byte("PFX")) + `","errors":["VM x: Fehler\nzwei"]}`}
	in, err := Read(t.Context(), f, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.VMs) != 1 || in.VMs[0].Name != "Büro" || in.VMs[0].Notes != "Zeile 1\r\nZeile 2" || !in.NeedsGuardian || len(in.Errors) != 2 || in.Errors[0] != "VM x: Fehler zwei" {
		t.Fatalf("%+v", in)
	}
	if in.Guardian == nil || len(f.password) != 48 {
		t.Fatal("Zertifikate fehlen")
	}
	if s, err := in.Guardian.Open(priv); err != nil || string(s.PFX) != "PFX" || s.Password != f.password {
		t.Fatalf("%v", err)
	}
	// Ohne Schlüssel in der Policy fragt das Skript die Zertifikate nicht ab.
	in, err = Read(t.Context(), f, "")
	if err != nil || in.Guardian != nil || f.password != "" {
		t.Fatalf("%+v %v", in, err)
	}
	// Ein Fehler nennt nie den Inhalt.
	f.out = `{"pfx":"geheim`
	if _, err := Read(t.Context(), f, key); err == nil || strings.Contains(err.Error(), "geheim") {
		t.Fatal(err)
	}
	f.err = runner.ErrBusy
	if _, err := Read(t.Context(), f, key); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
}

func TestCheckpoints(t *testing.T) {
	const a, b, cp = "0a1b2c3d-0000-4000-8000-000000000001", "0a1b2c3d-0000-4000-8000-000000000002", "0a1b2c3d-0000-4000-8000-0000000000ff"
	f := &fake{out: `{"results":[{"vm":"` + a + `","checkpoint":"` + cp + `","unsure":false,"error":""},{"vm":"` + b + `","checkpoint":"","unsure":true,"error":"Gast\nantwortet nicht"}],"vms":[` + fmt.Sprintf(vm, 1, "Büro", 2, true) + `],"errors":[]}`}
	m, err := Create(t.Context(), f, []string{a, b})
	if err != nil || !strings.Contains(f.params, `"action":"checkpoint"`) {
		t.Fatal(err, f.params)
	}
	if m[a].ID != cp || m[a].VM == nil || m[a].VM.Name != "Büro" || m[b].ID != "" || !m[b].Unsure || m[b].Error != "Gast antwortet nicht" {
		t.Fatalf("%+v", m)
	}
	// Prüfpunkt da, Beschreibung nicht.
	f.out = `{"results":[{"vm":"` + a + `","checkpoint":"` + cp + `","unsure":false,"error":""}],"vms":[],"errors":["Büro: weg"]}`
	if m, err := Create(t.Context(), f, []string{a}); err != nil || m[a].VM != nil || !strings.Contains(m[a].Error, "Büro: weg") {
		t.Fatalf("%+v %v", m, err)
	}

	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	l := []Checkpoint{{VM: a, ID: cp}, {VM: b, From: now.Add(-time.Minute), To: now.Add(time.Minute)}}
	for _, c := range []struct {
		name, out string
		now       time.Time
		left      int
		bad       bool
	}{
		{"beide gelöscht", `{"results":[{"removed":1,"error":""},{"removed":1,"error":""}]}`, now, 0, false},
		{"zweiter kann noch kommen", `{"results":[{"removed":0,"error":""},{"removed":0,"error":""}]}`, now, 1, false},
		{"Zeit vorbei", `{"results":[{"removed":0,"error":""},{"removed":0,"error":""}]}`, now.Add(time.Hour), 0, false},
		{"Fehler", `{"results":[{"removed":0,"error":"belegt"},{"removed":1,"error":""}]}`, now, 1, true},
		{"unlesbar", `{"results":[]}`, now, 2, true},
	} {
		f.out = c.out
		left, err := Remove(t.Context(), f, l, c.now)
		if len(left) != c.left || (err != nil) != c.bad {
			t.Errorf("%s: %+v %v", c.name, left, err)
		}
	}
	if !strings.Contains(f.params, fmt.Sprintf(`"to":%d`, now.Add(time.Minute).UnixMilli())) {
		t.Error(f.params)
	}
	f.err = errors.New("Zeitlimit")
	if left, err := Remove(t.Context(), f, l, now); err == nil || len(left) != 2 {
		t.Errorf("%+v %v", left, err)
	}
	if left, err := Remove(t.Context(), f, nil, now); err != nil || left != nil {
		t.Error("ohne Prüfpunkte aufgerufen")
	}
}
