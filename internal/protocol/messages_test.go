package protocol

import (
	"strings"
	"testing"
)

func validOS() OSInfo {
	return OSInfo{Family: "windows", Version: "10.0.26100", Build: 26100, Edition: "Professional", Arch: "amd64"}
}

func TestEnrollRequestValidate(t *testing.T) {
	ok := EnrollRequest{Token: NewToken(), CSR: []byte{1}, Hostname: "PC-01", OS: validOS(), Version: "0.1.0"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := []func(*EnrollRequest){
		func(r *EnrollRequest) { r.Token = "" },
		func(r *EnrollRequest) { r.Token = strings.ToLower(r.Token) },
		func(r *EnrollRequest) { r.Token = r.Token + "A" },
		func(r *EnrollRequest) { r.CSR = nil },
		func(r *EnrollRequest) { r.CSR = make([]byte, 5000) },
		func(r *EnrollRequest) { r.Hostname = "PC 01" },
		func(r *EnrollRequest) { r.Hostname = "pc.example.org" },
		func(r *EnrollRequest) { r.Hostname = "-pc" },
		func(r *EnrollRequest) { r.Hostname = "pc;calc" },
		func(r *EnrollRequest) { r.Hostname = strings.Repeat("a", 64) },
		func(r *EnrollRequest) { r.Version = "1" },
		func(r *EnrollRequest) { r.OS.Family = "Windows" },
		func(r *EnrollRequest) { r.OS.Arch = "x64" },
		func(r *EnrollRequest) { r.OS.Version = "10.0.26100; calc" },
		func(r *EnrollRequest) { r.OS.Edition = "Pro\nX" },
		func(r *EnrollRequest) { r.OS.Build = -1 },
	}
	for i, m := range mut {
		r := ok
		m(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("Fall %d wurde angenommen: %+v", i, r)
		}
	}
}

func TestAckValidate(t *testing.T) {
	ok := Ack{CommandID: NewID(), Status: AckRejected, Error: ErrCodeInvalidParams, Detail: "id: ungültig"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := []func(*Ack){
		func(a *Ack) { a.CommandID = "x" },
		func(a *Ack) { a.Status = "ok" },
		func(a *Ack) { a.Error = "Invalid Params" },
		func(a *Ack) { a.Detail = strings.Repeat("x", 501) },
		func(a *Ack) { a.Detail = "a\x1b[31mb" },
	}
	for i, m := range mut {
		a := ok
		m(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("Fall %d wurde angenommen", i)
		}
	}
}

func TestHeartbeatValidate(t *testing.T) {
	h := Heartbeat{Hostname: "PC-01", OS: validOS(), Version: "0.1.0", RuntimeVersion: "1.0.0"}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	h.RuntimeVersion = "latest"
	if err := h.Validate(); err == nil {
		t.Fatal("runtime_version latest angenommen")
	}
}
