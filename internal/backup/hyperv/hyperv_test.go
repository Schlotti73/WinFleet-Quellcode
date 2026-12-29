package hyperv

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func sample() *Description {
	return &Description{Format: 1, Host: Host{Name: "PC-01", Build: "26200", Processor: "AMD Ryzen", Version: "12.0"},
		Taken: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), Consistency: ConsistencyWriter,
		VM: VM{ID: "0a1b2c3d-0000-4000-8000-000000000001", Name: "Büro-Server", Generation: 2, Version: "12.0", State: StateRunning,
			Processors: 4, Memory: Memory{Startup: 4 << 30}, ConfigPath: `D:\VMs`, SnapshotPath: `D:\VMs`, TPM: true, GuestBackup: true,
			Disks:    []Disk{{Slot: Slot{Controller: "SCSI"}, Path: `D:\VMs\a.vhdx`, Chain: []Image{{Path: `D:\VMs\a.vhdx`, Type: "Dynamic", Size: 127 << 30}}}},
			Adapters: []Adapter{{Name: "Netzwerkkarte", Switch: "LAN", MAC: "00155D010203"}},
			Files:    []string{`D:\VMs\a.vhdx`}}}
}

func TestDescription(t *testing.T) {
	if !ValidID(VolumeGUID) {
		t.Fatalf("GUID %q", VolumeGUID)
	}
	b, err := sample().Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(bytes.NewReader(b))
	if err != nil || d.VM.Name != "Büro-Server" || d.VM.Disks[0].Controller != "SCSI" || !d.Taken.Equal(sample().Taken) {
		t.Fatalf("%+v %v", d, err)
	}
	for name, change := range map[string]func(*Description){
		"format":     func(d *Description) { d.Format = 2 },
		"id":         func(d *Description) { d.VM.ID = `..\boese` },
		"name":       func(d *Description) { d.VM.Name = "a\nb" },
		"leer":       func(d *Description) { d.VM.Name = "" },
		"generation": func(d *Description) { d.VM.Generation = 3 },
		"controller": func(d *Description) { d.VM.Disks[0].Controller = "'; calc" },
		"platz":      func(d *Description) { d.VM.Disks[0].Location = 999 },
		"mac":        func(d *Description) { d.VM.Adapters[0].MAC = "$(calc)00000" },
		"vlan":       func(d *Description) { d.VM.Adapters[0].VLAN = 5000 },
		"konsistenz": func(d *Description) { d.Consistency = "gut" },
		"grund":      func(d *Description) { d.Reason = "x" },
		"datei":      func(d *Description) { d.VM.Files = []string{""} },
		"lang":       func(d *Description) { d.VM.ConfigPath = strings.Repeat("a", 5000) },
	} {
		d := sample()
		change(d)
		if _, err := d.Encode(); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	for _, s := range []string{`{}`, `{"format":1,"fremd":1}`, string(b) + "{}", strings.Repeat(" ", MaxFile+1)} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("angenommen: %.30s", s)
		}
	}
	if id, ok := ParseFileName(FileName(sample().VM.ID)); !ok || id != sample().VM.ID {
		t.Error("Dateiname")
	}
	if _, ok := ParseFileName(GuardianName); ok {
		t.Error("guardian.json ist keine VM")
	}
}

func TestRate(t *testing.T) {
	for _, c := range []struct {
		state    string
		guest    bool
		selected bool
		writer   string
		want     string
		why      string
	}{
		{StateRunning, true, true, "", ConsistencyWriter, ""},
		{StateRunning, true, true, ReasonWriterFailed, ConsistencyCrash, ReasonWriterFailed},
		{StateRunning, true, false, "", ConsistencyCrash, ReasonNotOffered},
		{StateRunning, true, false, ReasonNoWriter, ConsistencyCrash, ReasonNoWriter},
		{StateRunning, false, false, "", ConsistencyCrash, ReasonNoGuest},
		{StateOff, false, false, ReasonWriterFailed, ConsistencyOff, ""},
		{StateSaved, false, false, "", ConsistencySaved, ""},
		{StatePaused, true, false, "", ConsistencyCrash, ReasonState},
	} {
		v := &VM{State: c.state, GuestBackup: c.guest}
		ok, reason := v.Selectable()
		if ok != (c.state == StateRunning && c.guest) {
			t.Errorf("%+v: auswählbar=%v", c, ok)
		}
		if got, why := v.Rate(c.selected, c.writer, reason); got != c.want || why != c.why {
			t.Errorf("%+v: %s %s", c, got, why)
		}
	}
}

func TestSeal(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	certs := []Certificate{{Thumbprint: "AB", Subject: "CN=Shielded VM Encryption Certificate"}}
	sec := Secret{PFX: []byte("geheimes-pfx"), Password: "geheimes-passwort"}
	g, err := Seal(priv.PublicKey().Bytes(), "PC-01", certs, sec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("geheim")) || bytes.Contains(b, []byte("Z2VoZWltZXM")) {
		t.Fatal("Geheimnis lesbar")
	}
	g, err = ParseGuardian(b)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := g.Open(priv); err != nil || string(s.PFX) != "geheimes-pfx" || s.Password != sec.Password {
		t.Fatalf("%v %v", s, err)
	}
	if _, err := g.Open(other); !errors.Is(err, ErrSealed) {
		t.Fatalf("fremder Schlüssel: %v", err)
	}
	g.Host = "anderer"
	if _, err := g.Open(priv); !errors.Is(err, ErrSealed) {
		t.Fatalf("veränderter Host: %v", err)
	}
	if _, err := Seal(make([]byte, 32), "PC-01", certs, sec); err == nil {
		t.Error("Nullschlüssel angenommen")
	}
	if _, err := Seal(priv.PublicKey().Bytes(), "PC-01", nil, Secret{}); err == nil {
		t.Error("leer angenommen")
	}
}

func TestSplitRecovery(t *testing.T) {
	const id = "0a1b2c3d-0000-4000-8000-0000000000ff"
	mk := func() VM {
		return VM{
			Disks: []Disk{
				{Slot: Slot{Controller: "SCSI"}, Path: `D:\a_2.avhdx`, Chain: []Image{{Path: `D:\a_2.avhdx`, Parent: `D:\a_1.avhdx`}, {Path: `D:\a_1.avhdx`, Parent: `D:\a.vhdx`}, {Path: `D:\a.vhdx`}}},
				{Slot: Slot{Controller: "SCSI", Location: 1}, Path: "Disk 3", PassThrough: true}},
			Checkpoints: []Checkpoint{{ID: "0a1b2c3d-0000-4000-8000-0000000000aa", Disks: []string{`D:\a.vhdx`}}, {ID: id, Disks: []string{`d:\A_1.avhdx`}}},
			Files:       []string{`D:\a_2.avhdx`, `D:\a_1.avhdx`, `D:\a.vhdx`, `D:\Snapshots\0A1B2C3D-0000-4000-8000-0000000000FF.VMRS`, `D:\Snapshots\0A1B2C3D-0000-4000-8000-0000000000AA.VMRS`},
		}
	}
	v := mk()
	r, err := v.SplitRecovery(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Disks) != 1 || r.Disks[0].Path != `D:\a_2.avhdx` || len(r.Disks[0].Chain) != 3 || len(r.Files) != 2 {
		t.Errorf("%+v", r)
	}
	if v.Disks[0].Path != `D:\a_1.avhdx` || len(v.Disks[0].Chain) != 2 || !v.Disks[1].PassThrough || len(v.Checkpoints) != 1 || len(v.Files) != 3 {
		t.Errorf("%+v", v)
	}
	// Eine Festplatte ohne Prüfpunkt oder ein fehlender Prüfpunkt: unverändert.
	for _, change := range []func(*VM){
		func(v *VM) { v.Disks[0].Chain = v.Disks[0].Chain[2:] },
		func(v *VM) { v.Checkpoints[1].Disks = nil },
		func(v *VM) { v.Checkpoints = v.Checkpoints[:1] },
	} {
		v := mk()
		change(&v)
		if _, err := v.SplitRecovery(id); err == nil || v.Disks[0].Path != `D:\a_2.avhdx` || len(v.Files) != 5 {
			t.Errorf("%v %+v", err, v)
		}
	}
	// recovery und consistency gehören zusammen.
	d := Description{Format: Format, Consistency: ConsistencyCheckpoint, VM: VM{ID: id, Name: "x", Generation: 2, State: StateRunning}}
	if d.Validate() == nil {
		t.Error("checkpoint ohne recovery")
	}
	d.Recovery = r
	if err := d.Validate(); err != nil {
		t.Error(err)
	}
	d.Consistency = ConsistencyCrash
	if d.Validate() == nil {
		t.Error("recovery ohne checkpoint")
	}
}
