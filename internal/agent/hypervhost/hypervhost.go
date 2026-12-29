// Package hypervhost erhebt vor dem Snapshot die VMs eines Hyper-V-Hosts und
// seine Guardian-Zertifikate (B6, S6, I24) und legt für den Snapshot
// Prüfpunkte an, alles über hyperv.ps1.
package hypervhost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Schlotti73/WinFleet/internal/agent/ps"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
)

// ErrBusy: Ein anderes Skript läuft noch; später erneut versuchen.
var ErrBusy = runner.ErrBusy

// Timeout für das Skript, auch bei vielen VMs.
const Timeout = 10 * time.Minute

// Scripter führt ein Skript aus (runner.Reserved).
type Scripter interface {
	Run(ctx context.Context, script string, params any, timeout time.Duration) (runner.Result, error)
}

// Info ist das Ergebnis.
type Info struct {
	Host hyperv.Host
	VMs  []hyperv.VM
	// Guardian sind die verschlüsselten Zertifikate, nil ohne.
	Guardian *hyperv.Guardian
	// NeedsGuardian: Es gibt eine VM mit vTPM.
	NeedsGuardian bool
	// Errors nennt, was sich nicht lesen ließ.
	Errors []string
}

type output struct {
	Host         hyperv.Host          `json:"host"`
	VMs          []hyperv.VM          `json:"vms"`
	Certificates []hyperv.Certificate `json:"certificates"`
	PFX          []byte               `json:"pfx"`
	Errors       []string             `json:"errors"`
}

// Read erhebt alles. key ist der öffentliche Schlüssel aus der
// Sicherungs-Policy (64 Hex-Zeichen); ohne ihn bleiben die Zertifikate weg.
func Read(ctx context.Context, s Scripter, key string) (Info, error) {
	password := ""
	var public []byte
	if key != "" {
		var err error
		if public, err = hex.DecodeString(key); err != nil {
			return Info{}, fmt.Errorf("Schlüssel für die Guardian-Zertifikate: %w", err)
		}
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return Info{}, err
		}
		password = hex.EncodeToString(b)
	}
	res, err := s.Run(ctx, ps.HyperV, map[string]string{"action": "describe", "pfx_password": password}, Timeout)
	if err != nil {
		return Info{}, err
	}
	var o output
	if err := json.Unmarshal(res.Data, &o); err != nil {
		// Den Inhalt nie nennen: Er enthält die Zertifikate.
		return Info{}, errors.New("Ausgabe von hyperv.ps1 unlesbar")
	}
	in := Info{}
	for _, e := range o.Errors {
		in.Errors = append(in.Errors, clean(e, 1000))
	}
	h := o.Host
	in.Host = hyperv.Host{Name: clean(h.Name, 256), Build: clean(h.Build, 64), Processor: clean(h.Processor, 256), Version: clean(h.Version, 32)}
	var bad []string
	in.VMs, bad = checkVMs(o.VMs)
	in.Errors = append(in.Errors, bad...)
	for _, v := range in.VMs {
		in.NeedsGuardian = in.NeedsGuardian || v.TPM
	}
	if len(o.PFX) > 0 && public != nil {
		for i := range o.Certificates {
			o.Certificates[i].Subject = clean(o.Certificates[i].Subject, 1024)
		}
		in.Guardian, err = hyperv.Seal(public, in.Host.Name, o.Certificates, hyperv.Secret{PFX: o.PFX, Password: password})
		if err != nil {
			in.Errors = append(in.Errors, clean(err.Error(), 1000))
		}
	}
	return in, nil
}

func checkVMs(l []hyperv.VM) (vms []hyperv.VM, bad []string) {
	for _, v := range l {
		if len(vms) == hyperv.MaxVMs {
			return vms, append(bad, fmt.Sprintf("mehr als %d VMs", hyperv.MaxVMs))
		}
		v.Name = clean(v.Name, 1024)
		if err := v.Validate(); err != nil {
			bad = append(bad, clean(v.Name+": "+err.Error(), 1000))
			continue
		}
		vms = append(vms, v)
	}
	return vms, bad
}

// Checkpoint ist ein Prüfpunkt der Sicherung. Er steht auf der Platte, bevor
// Hyper-V ihn anlegt, damit ihn der Agent nach einem Absturz findet.
type Checkpoint struct {
	VM string `json:"vm"`
	// ID ist leer, solange der Agent sie nicht kennt. Dann gehört ihm jeder
	// Wiederherstellungsprüfpunkt der VM, der zwischen From und To entstand.
	ID   string    `json:"id,omitempty"`
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Created ist das Ergebnis für eine VM.
type Created struct {
	ID string // Kennung des Prüfpunkts, leer ohne
	// VM beschreibt die VM mit dem Prüfpunkt; nil, wenn das nicht ging.
	VM    *hyperv.VM
	Error string
	// Unsure: Hyper-V legt den Prüfpunkt vielleicht noch an.
	Unsure bool
}

// CreateTimeout ist das Zeitlimit für die Prüfpunkte von n VMs.
func CreateTimeout(n int) time.Duration { return 5*time.Minute + time.Duration(n)*time.Minute }

// Create legt je VM einen Prüfpunkt an, Schlüssel des Ergebnisses ist die ID
// der VM. Bei einem Fehler ist offen, welche entstanden sind.
func Create(ctx context.Context, s Scripter, vms []string) (map[string]Created, error) {
	res, err := s.Run(ctx, ps.HyperV, map[string]any{"action": "checkpoint", "vms": vms}, CreateTimeout(len(vms)))
	if err != nil {
		return nil, err
	}
	var o struct {
		Results []struct {
			VM         string `json:"vm"`
			Checkpoint string `json:"checkpoint"`
			Unsure     bool   `json:"unsure"`
			Error      string `json:"error"`
		} `json:"results"`
		VMs    []hyperv.VM `json:"vms"`
		Errors []string    `json:"errors"`
	}
	if err := json.Unmarshal(res.Data, &o); err != nil {
		return nil, fmt.Errorf("Ausgabe von hyperv.ps1: %w", err)
	}
	desc, bad := checkVMs(o.VMs)
	bad = append(o.Errors, bad...)
	out := map[string]Created{}
	for _, r := range o.Results {
		if r.Checkpoint != "" && !hyperv.ValidID(r.Checkpoint) {
			return nil, errors.New("hyperv.ps1: Kennung des Prüfpunkts ungültig")
		}
		c := Created{ID: r.Checkpoint, Error: clean(r.Error, 500), Unsure: r.Unsure}
		for i := range desc {
			if desc[i].ID == r.VM {
				c.VM = &desc[i]
			}
		}
		if c.ID != "" && c.VM == nil {
			c.Error = clean("Beschreibung fehlt: "+strings.Join(bad, "; "), 500)
		}
		out[r.VM] = c
	}
	return out, nil
}

// Remove löscht Prüfpunkte der Sicherung und liefert die, die noch da sind
// oder noch entstehen können, mit den Fehlern dazu.
func Remove(ctx context.Context, s Scripter, l []Checkpoint, now time.Time) (left []Checkpoint, err error) {
	if len(l) == 0 {
		return nil, nil
	}
	type item struct {
		VM         string `json:"vm"`
		Checkpoint string `json:"checkpoint"`
		From       int64  `json:"from"`
		To         int64  `json:"to"`
	}
	items := make([]item, len(l))
	for i, c := range l {
		items[i] = item{c.VM, c.ID, c.From.UnixMilli(), c.To.UnixMilli()}
	}
	res, err := s.Run(ctx, ps.HyperV, map[string]any{"action": "remove", "items": items}, CreateTimeout(2*len(l)))
	if err != nil {
		return l, err
	}
	var o struct {
		Results []struct {
			Removed int    `json:"removed"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(res.Data, &o); err != nil || len(o.Results) != len(l) {
		return l, errors.New("Ausgabe von hyperv.ps1 unlesbar")
	}
	var errs []error
	for i, r := range o.Results {
		switch {
		case r.Error != "":
			errs = append(errs, fmt.Errorf("%s: %s", l[i].VM, clean(r.Error, 500)))
			left = append(left, l[i])
		case l[i].ID == "" && r.Removed == 0 && now.Before(l[i].To):
			left = append(left, l[i])
		}
	}
	return left, errors.Join(errs...)
}

// clean macht aus Text des Hosts eine Zeile ohne Steuerzeichen.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	s = strings.TrimSpace(s)
	for len(s) > max {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s
}

// Session ist der Zugang für einen Lauf: Andere Skripte warten bis Release.
type Session struct {
	Scripter Scripter
	Done     func()
}

// Read erhebt die VMs.
func (s Session) Read(ctx context.Context, key string) (Info, error) {
	return Read(ctx, s.Scripter, key)
}

// Create legt Prüfpunkte an.
func (s Session) Create(ctx context.Context, vms []string) (map[string]Created, error) {
	return Create(ctx, s.Scripter, vms)
}

// Remove löscht Prüfpunkte der Sicherung.
func (s Session) Remove(ctx context.Context, l []Checkpoint, now time.Time) ([]Checkpoint, error) {
	return Remove(ctx, s.Scripter, l, now)
}

// Release gibt die Skripte frei.
func (s Session) Release() { s.Done() }
